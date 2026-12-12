//! Pure-compute verdict evaluation.
//!
//! [`evaluate`] walks a `(capability, request, guards)` tuple through the
//! sync checks that do not require I/O or mutable kernel state:
//!
//! 1. Issuer trust + signature + time-bound verification via
//!    [`crate::capability_verify::verify_capability`], with the issuer key
//!    resolved under the `Capability` role.
//! 2. Subject-binding check: `agent_id`, parsed as a strict key id, equals
//!    the capability subject's key id.
//! 3. Portable scope match via [`crate::scope::resolve_matching_grants`].
//! 4. Guard pipeline: every registered guard is invoked in order;
//!    fail-closed on error or `Deny`.
//!
//! What it does NOT do (fenced into `chio-kernel` proper):
//!
//! - Revocation membership lookup (stateful `RevocationStore`).
//! - Budget mutation (stateful `BudgetStore`).
//! - Delegation-chain ancestor inspection against the receipt store.
//! - DPoP proof verification with nonce replay (LRU-backed).
//! - Governed-transaction policy evaluation (pulls in chio-governance).
//! - Payment authorisation (async adapter trait).
//! - Tool dispatch to wrapped servers (async transport).
//! - Receipt persistence / Merkle checkpointing (SQL / IO).
//!
//! Callers (`chio-kernel::ChioKernel::evaluate_tool_call`, the browser
//! and mobile adapters) wrap this pure core in the I/O checks they need.
//!
//! # Subject possession is the caller's obligation
//!
//! The subject check compares `request.agent_id` with the capability subject.
//! Nothing in this crate proves that the caller holds the subject's key: the
//! verified caller type and the proof of possession live in `std` crates that
//! this `no_std` core cannot depend on. Every caller of an `evaluate*` entry
//! point must have proven possession of the subject key (a subject proof or
//! an equivalent transport binding) for the request before it sets
//! `agent_id`, and must refuse the request when it has not. Without that
//! proof, `agent_id` is a claim, and a bearer of the token passes the check.
//!
//! Verified-core boundary note:
//! `formal/proof-manifest.toml` names this module as covered Rust surface for
//! the current bounded verified core. The covered semantics stop at pure
//! capability verification, subject binding, portable scope matching, and the
//! synchronous guard pipeline; revocation lookups, budget mutation, DPoP, and
//! tool dispatch stay outside this module and outside the present proof claim.

use alloc::string::{String, ToString};

use chio_core_types::capability::{
    features::CapabilityNegotiation, scope::ChioScope, token::CapabilityToken,
};
use chio_core_types::crypto::{KeyId, RoleKeyResolver};

use crate::budget_split::{BudgetRegistry, NoopBudgetRegistry};
use crate::capability_verify::{
    admit_delegated_budget, verify_capability_with_budgets, CapabilityError, SecurityBindingState,
    TrustRootResolver, VerifiedCapability,
};
use crate::clock::Clock;
use crate::guard::{Guard, GuardContext, PortableToolCallRequest};
use crate::normalized::{NormalizationError, NormalizedEvaluationVerdict};
use crate::scope::resolve_matching_grants;
use crate::Verdict;
use crate::{guard_projection_allows_continuation, guard_step_admits, GuardStep};

/// Inputs to [`evaluate`]. Grouped into a struct so the call site stays
/// tidy and future fields (e.g. a policy-digest override) can be added
/// without breaking the public signature.
pub struct EvaluateInput<'a> {
    /// Tool call request being evaluated.
    ///
    /// `request.agent_id` must be the capability subject's key id in strict
    /// hex (64 lowercase characters), and the caller must already have proven
    /// that the requester holds that subject key. This crate compares the id;
    /// it cannot prove possession (see the module docs).
    pub request: &'a PortableToolCallRequest,
    /// The capability token authorising this call.
    pub capability: &'a CapabilityToken,
    /// Trusted keys by role. The capability issuer is resolved under the
    /// `Capability` role (typically the CA, kernel and authority keys).
    pub keys: &'a dyn RoleKeyResolver,
    /// Clock used for time-bound enforcement.
    pub clock: &'a dyn Clock,
    /// Guard pipeline. Evaluated in order, fail-closed on deny or error.
    pub guards: &'a [&'a dyn Guard],
    /// Optional filesystem roots from the owning session, passed through to
    /// guards that enforce root-based resource protection.
    pub session_filesystem_roots: Option<&'a [String]>,
}

/// Verdict + context produced by [`evaluate`].
///
/// On `Verdict::Allow` the caller is handed the `VerifiedCapability` and
/// the matched grant index; the full kernel uses those to drive budget
/// accounting, receipt construction, and tool dispatch.
#[derive(Debug, Clone)]
pub struct EvaluationVerdict {
    /// The three-valued verdict. `PendingApproval` is never produced by
    /// the core; only Allow / Deny flow out of this module.
    pub verdict: Verdict,
    /// Human-readable deny reason when `verdict == Deny`.
    pub reason: Option<String>,
    /// Grant index that admitted the request. Populated on Allow.
    pub matched_grant_index: Option<usize>,
    /// Verified capability snapshot. May be populated after signature and time
    /// checks succeed, including when a later guard denies. Unsupported security
    /// bindings are refused without exposing this snapshot.
    pub verified: Option<VerifiedCapability>,
}

impl EvaluationVerdict {
    /// Is this an allow verdict?
    #[must_use]
    pub fn is_allow(&self) -> bool {
        self.verdict == Verdict::Allow
    }

    /// Is this a deny verdict?
    #[must_use]
    pub fn is_deny(&self) -> bool {
        self.verdict == Verdict::Deny
    }

    /// Project this evaluation result into the proof-facing normalized AST.
    pub fn normalized(
        &self,
        request: &PortableToolCallRequest,
    ) -> Result<NormalizedEvaluationVerdict, NormalizationError> {
        NormalizedEvaluationVerdict::try_from_evaluation(request, self)
    }
}

/// Errors the portable core can raise.
///
/// These are portable-kernel equivalents of the
/// `chio_kernel::KernelError` variants that can be produced without any
/// I/O. The caller in `chio-kernel` maps them onto its richer
/// `KernelError` surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelCoreError {
    /// Capability signature or issuer trust failed.
    InvalidCapability(CapabilityError),
    /// Subject mismatch: `request.agent_id` is not the capability subject's
    /// key id in strict hex. A malformed `agent_id` is a mismatch.
    SubjectMismatch { expected: KeyId, actual: String },
    /// No grant in scope covers the requested tool/server.
    OutOfScope { tool: String, server: String },
    /// Portable scope matching failed closed on an unsupported constraint.
    ConstraintError { reason: String },
    /// The capability requires stateful enforcement unavailable in this runtime.
    UnsupportedCapabilityFeature { feature: String },
    /// A guard returned a fail-closed error.
    GuardError { guard: String, reason: String },
    /// A guard denied the request outright.
    GuardDenied { guard: String },
}

impl KernelCoreError {
    /// Human-readable reason for the deny verdict.
    #[must_use]
    pub fn deny_reason(&self) -> String {
        match self {
            KernelCoreError::InvalidCapability(error) => match error {
                CapabilityError::UntrustedIssuer => {
                    "capability issuer is not a trusted CA".to_string()
                }
                CapabilityError::InvalidSignature => "capability signature is invalid".to_string(),
                CapabilityError::NotYetValid => "capability not yet valid".to_string(),
                CapabilityError::Expired => "capability has expired".to_string(),
                CapabilityError::AttenuationViolation(msg) => {
                    let mut out = String::from("capability rejected by chain binding: ");
                    out.push_str(msg);
                    out
                }
                CapabilityError::BudgetSplitRejected(err) => {
                    let mut out = String::from("capability budget split rejected: ");
                    // alloc::fmt is available; use core formatting.
                    let formatted = alloc::format!("{err}");
                    out.push_str(&formatted);
                    out
                }
                CapabilityError::Internal(msg) => {
                    let mut out = String::from("capability verification failed: ");
                    out.push_str(msg);
                    out
                }
            },
            KernelCoreError::SubjectMismatch { expected, actual } => {
                let mut out = String::from("request agent ");
                out.push_str(actual);
                out.push_str(" does not match capability subject ");
                out.push_str(&expected.to_hex());
                out
            }
            KernelCoreError::OutOfScope { tool, server } => {
                let mut out = String::from("requested tool ");
                out.push_str(tool);
                out.push_str(" on server ");
                out.push_str(server);
                out.push_str(" is not in capability scope");
                out
            }
            KernelCoreError::ConstraintError { reason } => {
                let mut out = String::from("constraint evaluation failed: ");
                out.push_str(reason);
                out
            }
            KernelCoreError::UnsupportedCapabilityFeature { feature } => {
                let mut out = String::from("capability feature unsupported on this runtime: ");
                out.push_str(feature);
                out
            }
            KernelCoreError::GuardError { guard, reason } => {
                let mut out = String::from("guard \"");
                out.push_str(guard);
                out.push_str("\" error (fail-closed): ");
                out.push_str(reason);
                out
            }
            KernelCoreError::GuardDenied { guard } => {
                let mut out = String::from("guard \"");
                out.push_str(guard);
                out.push_str("\" denied the request");
                out
            }
        }
    }
}

fn out_of_scope_error(request: &PortableToolCallRequest) -> KernelCoreError {
    KernelCoreError::OutOfScope {
        tool: request.tool_name.clone(),
        server: request.server_id.clone(),
    }
}

fn resolve_matched_grant_index(
    scope: &ChioScope,
    request: &PortableToolCallRequest,
) -> Result<usize, KernelCoreError> {
    let matches = match resolve_matching_grants(
        scope,
        &request.tool_name,
        &request.server_id,
        &request.arguments,
    ) {
        Ok(matches) => matches,
        Err(crate::ScopeMatchError::OutOfScope) => return Err(out_of_scope_error(request)),
        Err(crate::ScopeMatchError::ConstraintError(reason)) => {
            return Err(KernelCoreError::ConstraintError { reason });
        }
    };

    matches
        .first()
        .map(|matched| matched.index)
        .ok_or_else(|| out_of_scope_error(request))
}

/// Primary entry point for the portable kernel core.
///
/// Performs in order:
///
/// 1. Capability signature / issuer / time-bound verification.
/// 2. Subject binding: `agent_id` equals the capability subject key id. The
///    caller must have proven possession of that key first (module docs).
/// 3. Portable scope match.
/// 4. Guard pipeline (fail-closed).
///
/// Returns `Ok(EvaluationVerdict)` for Allow or Deny. An `Err` is only
/// returned when the underlying `verify_canonical` machinery reports an
/// internal failure that is not a clean verify-false; semantically this
/// is still a deny at the caller's level and chio-kernel maps it onto
/// `KernelError::Internal`.
///
/// This entry point uses a [`NoopBudgetRegistry`]; the
/// [`evaluate_with_budgets`] entry point lets a hosted kernel inject its own
/// [`BudgetRegistry`] so sibling-sum oversubscription is rejected at
/// evaluation time.
///
/// This entry point does not enforce chain binding for attenuated delegated
/// tokens because it has no trust-root resolver. Production kernels that
/// accept attenuation should call [`evaluate_full`].
pub fn evaluate(input: EvaluateInput<'_>) -> EvaluationVerdict {
    let mut budgets = NoopBudgetRegistry;
    evaluate_with_budgets(input, &mut budgets)
}

/// Evaluate with a sibling-sum budget registry. Hosted kernels that track
/// delegated children should call this so an oversubscribed sibling fails
/// closed after the request is otherwise allowed.
pub fn evaluate_with_budgets(
    input: EvaluateInput<'_>,
    budgets: &mut dyn BudgetRegistry,
) -> EvaluationVerdict {
    // Step 1: capability verification.
    if input.capability.attenuation_proof.is_some() {
        let core_err = KernelCoreError::InvalidCapability(CapabilityError::AttenuationViolation(
            "chain-binding requires a trust-root resolver on the evaluate path".to_string(),
        ));
        return deny(core_err, None, None);
    }

    let mut verify_only_budgets = NoopBudgetRegistry;
    let verified = match verify_capability_with_budgets(
        input.capability,
        input.keys,
        input.clock,
        &mut verify_only_budgets,
    ) {
        Ok(verified) => verified,
        Err(error) => {
            let core_err = KernelCoreError::InvalidCapability(error);
            return deny(core_err, None, None);
        }
    };

    finish_verified_evaluation(input, verified, budgets)
}

/// Full current-semantics evaluation entry point.
///
/// Same five steps as [`evaluate`] but uses
/// [`crate::capability_verify::verify_capability_full`] for capability
/// verification, which threads:
///
/// - the peer-negotiated feature profile, and
/// - the per-issuer trust-root resolver
///
/// in addition to the signature, issuer and time checks. Production kernels (`chio-kernel`,
/// `chio-kernel-browser`, `chio-kernel-mobile`, `chio-cpp-kernel-ffi`,
/// `chio-ag-ui-proxy`) call this path so chain-binding and feature validation
/// are exercised on the hot path.
pub fn evaluate_full(
    input: EvaluateInput<'_>,
    peer: &CapabilityNegotiation,
    trust_root: &dyn TrustRootResolver,
    budgets: &mut dyn BudgetRegistry,
) -> EvaluationVerdict {
    evaluate_full_with_root(input, peer, None, trust_root, budgets)
}

/// Full evaluation with authenticated optional-family root evidence.
pub fn evaluate_full_with_root(
    input: EvaluateInput<'_>,
    peer: &CapabilityNegotiation,
    direct_root: Option<&CapabilityToken>,
    trust_root: &dyn TrustRootResolver,
    budgets: &mut dyn BudgetRegistry,
) -> EvaluationVerdict {
    evaluate_full_with_evidence(
        input,
        crate::capability_verify::CapabilityEvidenceContext {
            features: crate::capability_verify::CapabilityFeatureContext { peer, direct_root },
            ancestors: &[],
        },
        trust_root,
        budgets,
    )
}

/// Evaluate with signed intermediate capability evidence for recursive chains.
pub fn evaluate_full_with_evidence(
    input: EvaluateInput<'_>,
    evidence: crate::capability_verify::CapabilityEvidenceContext<'_>,
    trust_root: &dyn TrustRootResolver,
    budgets: &mut dyn BudgetRegistry,
) -> EvaluationVerdict {
    // Step 1: capability verification with all defenses except
    // persistent sibling-sum admission. Admission mutates the supplied
    // registry, so defer it until subject, scope, and guard checks have
    // passed. Otherwise a validly signed token for the wrong request can
    // consume sibling share and starve later valid siblings.
    let mut verify_only_budgets = NoopBudgetRegistry;
    let verified = match crate::capability_verify::verify_capability_full_with_evidence(
        input.capability,
        input.keys,
        input.clock,
        evidence,
        trust_root,
        &mut verify_only_budgets,
    ) {
        Ok(verified) => verified,
        Err(error) => {
            let core_err = KernelCoreError::InvalidCapability(error);
            return deny(core_err, None, None);
        }
    };
    if verified.uses_aggregate_budget() {
        return deny(
            KernelCoreError::UnsupportedCapabilityFeature {
                feature: "aggregate invocation enforcement".to_string(),
            },
            None,
            Some(verified),
        );
    }
    if verified.uses_cumulative_approval() {
        return deny(
            KernelCoreError::UnsupportedCapabilityFeature {
                feature: "cumulative approval enforcement".to_string(),
            },
            None,
            Some(verified),
        );
    }

    finish_verified_evaluation(input, verified, budgets)
}

fn finish_verified_evaluation(
    input: EvaluateInput<'_>,
    verified: VerifiedCapability,
    budgets: &mut dyn BudgetRegistry,
) -> EvaluationVerdict {
    // Pure verification is shared with native admission, which retains the
    // original token and enforces an authoritative security context. Portable
    // evaluation has no such context and must refuse before guards or budgets.
    // Every value read from here on comes from the verified capability.
    match verified.security_binding() {
        SecurityBindingState::Bound(_) => {
            return deny(
                KernelCoreError::UnsupportedCapabilityFeature {
                    feature: "authenticated security context".to_string(),
                },
                None,
                None,
            );
        }
        SecurityBindingState::Absent => {}
        SecurityBindingState::Invalid(reason) => {
            return deny(
                KernelCoreError::InvalidCapability(CapabilityError::AttenuationViolation(
                    reason.clone(),
                )),
                None,
                None,
            );
        }
    }

    // Step 2: subject binding, typed. `agent_id` must parse as a strict key
    // id; a malformed id is a mismatch, never a string comparison.
    let subject_matches =
        KeyId::from_hex(&input.request.agent_id).is_ok_and(|agent| agent == verified.subject());
    if !subject_matches {
        let core_err = KernelCoreError::SubjectMismatch {
            expected: verified.subject(),
            actual: input.request.agent_id.clone(),
        };
        return deny(core_err, None, Some(verified));
    }

    // Step 3: scope match.
    let matched_grant_index = match resolve_matched_grant_index(verified.scope(), input.request) {
        Ok(index) => index,
        Err(error) => return deny(error, None, Some(verified)),
    };

    // Step 4: guard pipeline.
    let ctx = GuardContext {
        request: input.request,
        scope: verified.scope(),
        agent_id: &input.request.agent_id,
        server_id: &input.request.server_id,
        session_filesystem_roots: input.session_filesystem_roots,
        matched_grant_index: Some(matched_grant_index),
    };

    for guard in input.guards {
        let evaluation = guard.evaluate(&ctx);
        let step = match &evaluation {
            Ok(verdict) => GuardStep::from(*verdict),
            Err(_) => GuardStep::Error,
        };
        let projected_allows = guard_step_admits(step);
        if guard_projection_allows_continuation(projected_allows, step)
            && matches!(&evaluation, Ok(Verdict::Allow))
        {
            continue;
        }

        match evaluation {
            Ok(_) => {
                // A sync guard cannot open an approval, so PendingApproval fails closed.
                let core_err = KernelCoreError::GuardDenied {
                    guard: guard.name().to_string(),
                };
                return deny(core_err, Some(matched_grant_index), Some(verified));
            }
            Err(error) => {
                let core_err = KernelCoreError::GuardError {
                    guard: guard.name().to_string(),
                    reason: error.deny_reason(),
                };
                return deny(core_err, Some(matched_grant_index), Some(verified));
            }
        }
    }

    // Step 5: mutate delegated sibling budget only after every deny-capable
    // local check has passed.
    if let Err(error) = admit_delegated_budget(&verified, budgets) {
        let core_err = KernelCoreError::InvalidCapability(error);
        return deny(core_err, Some(matched_grant_index), Some(verified));
    }

    EvaluationVerdict {
        verdict: Verdict::Allow,
        reason: None,
        matched_grant_index: Some(matched_grant_index),
        verified: Some(verified),
    }
}

fn deny(
    error: KernelCoreError,
    matched_grant_index: Option<usize>,
    verified: Option<VerifiedCapability>,
) -> EvaluationVerdict {
    EvaluationVerdict {
        verdict: Verdict::Deny,
        reason: Some(error.deny_reason()),
        matched_grant_index,
        verified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_keys::PinnedRoleKeys;
    use crate::{BudgetRegistry, InMemoryBudgetRegistry, MAX_BUDGET_SHARE_BPS};
    #[cfg(not(target_has_atomic = "ptr"))]
    use alloc::boxed::Box as Shared;
    #[cfg(target_has_atomic = "ptr")]
    use alloc::sync::Arc as Shared;
    use alloc::vec;
    use chio_core_types::capability::{
        aggregate_invocation::{AggregateInvocationBudget, AggregateInvocationScope},
        attenuation::{scope_hash, DelegationLink, DelegationLinkBody},
        features::AGGREGATE_INVOCATION_BUDGET,
        scope::{ChioScope, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody, CHIO_CAPABILITY_SCHEMA},
    };
    use chio_core_types::crypto::{sign_wrapped, AuthorityRole, KeySet, Keypair, RoleSigner};

    fn capability_signer(issuer: &Keypair) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Capability, Shared::new(issuer.clone()))
    }

    fn grant(server_id: &str, tool_name: &str) -> ToolGrant {
        ToolGrant {
            server_id: server_id.to_string(),
            tool_name: tool_name.to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }
    }

    fn request() -> PortableToolCallRequest {
        PortableToolCallRequest {
            request_id: "req-1".to_string(),
            tool_name: "echo".to_string(),
            server_id: "srv-a".to_string(),
            agent_id: "agent-1".to_string(),
            arguments: serde_json::json!({"msg":"hello"}),
        }
    }

    fn delegated_scope() -> ChioScope {
        let mut echo = grant("srv-a", "echo");
        echo.operations.push(Operation::Delegate);
        ChioScope {
            grants: vec![echo],
            ..ChioScope::default()
        }
    }

    fn delegated_capability(
        issuer: &Keypair,
        subject: &Keypair,
        parent_capability_id: &str,
    ) -> CapabilityToken {
        delegated_by(issuer, subject, parent_capability_id, &Keypair::generate())
    }

    fn delegated_by(
        issuer: &Keypair,
        subject: &Keypair,
        parent_capability_id: &str,
        delegator: &Keypair,
    ) -> CapabilityToken {
        let key = delegator.public_key();
        let scope = delegated_scope();
        let parent_link = match DelegationLink::sign(
            DelegationLinkBody {
                capability_id: parent_capability_id.to_string(),
                delegator: key.id(),
                delegatee: subject.public_key().id(),
                attenuations: vec![],
                timestamp: 100,
                scope_hash: scope_hash(&scope).expect("pass-through delegation scope"),
                aggregate_budget: None,
                cumulative_approval: None,
            },
            &subject_signer(delegator),
        ) {
            Ok(link) => link,
            Err(error) => panic!("failed to sign parent delegation link: {error:?}"),
        };

        match CapabilityToken::sign_with_keys(
            CapabilityTokenBody {
                id: "child-capability".to_string(),
                issuer: issuer.public_key().id(),
                subject: subject.public_key().id(),
                scope,
                issued_at: 100,
                expires_at: 200,
                delegation_chain: vec![parent_link],
                aggregate_invocation_budget: None,
            },
            KeySet::from_untrusted_keys([key]).expect("delegator key"),
            &capability_signer(issuer),
        ) {
            Ok(token) => token,
            Err(error) => panic!("failed to sign delegated capability: {error:?}"),
        }
    }

    fn subject_signer(key: &Keypair) -> RoleSigner {
        RoleSigner::new(AuthorityRole::Subject, Shared::new(key.clone()))
    }

    fn direct_capability(issuer: &Keypair, subject: &Keypair) -> CapabilityToken {
        match CapabilityToken::sign(
            CapabilityTokenBody {
                id: "direct-capability".to_string(),
                issuer: issuer.public_key().id(),
                subject: subject.public_key().id(),
                scope: ChioScope {
                    grants: vec![grant("srv-a", "echo")],
                    resource_grants: vec![],
                    prompt_grants: vec![],
                },
                issued_at: 100,
                expires_at: 200,
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            &capability_signer(issuer),
        ) {
            Ok(token) => token,
            Err(error) => panic!("failed to sign direct capability: {error:?}"),
        }
    }

    struct FixedGuard {
        name: &'static str,
        result: Result<Verdict, KernelCoreError>,
    }

    impl Guard for FixedGuard {
        fn name(&self) -> &str {
            self.name
        }

        fn evidence_declaration(&self) -> crate::GuardEvidenceDeclaration {
            crate::GuardEvidenceDeclaration::SAFE
        }

        fn evaluate(&self, _ctx: &GuardContext<'_>) -> Result<Verdict, KernelCoreError> {
            self.result.clone()
        }
    }

    fn evaluate_fixed_guard(guard: &dyn Guard) -> EvaluationVerdict {
        let issuer = Keypair::generate();
        let subject = Keypair::generate();
        let capability = direct_capability(&issuer, &subject);
        let mut request = request();
        request.agent_id = subject.public_key().id().to_hex();
        let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
        let clock = crate::FixedClock::new(150);
        let guards = [guard];

        evaluate(EvaluateInput {
            request: &request,
            capability: &capability,
            keys: &keys,
            clock: &clock,
            guards: &guards,
            session_filesystem_roots: None,
        })
    }

    #[test]
    fn resolve_matched_grant_index_uses_scope_specificity_order() {
        let scope = ChioScope {
            grants: vec![grant("*", "*"), grant("srv-a", "echo")],
            resource_grants: vec![],
            prompt_grants: vec![],
        };

        let matched_index = resolve_matched_grant_index(&scope, &request());

        assert_eq!(matched_index, Ok(1));
    }

    #[test]
    fn resolve_matched_grant_index_maps_missing_grant_to_request_identity() {
        let scope = ChioScope {
            grants: vec![grant("srv-b", "echo")],
            resource_grants: vec![],
            prompt_grants: vec![],
        };

        let error = resolve_matched_grant_index(&scope, &request());

        assert_eq!(
            error,
            Err(KernelCoreError::OutOfScope {
                tool: "echo".to_string(),
                server: "srv-a".to_string(),
            })
        );
    }

    #[test]
    fn guard_projection_preserves_deny_and_pending_error_attribution() {
        let denied = evaluate_fixed_guard(&FixedGuard {
            name: "deny-guard",
            result: Ok(Verdict::Deny),
        });
        assert_eq!(
            denied.reason.as_deref(),
            Some("guard \"deny-guard\" denied the request")
        );

        let pending = evaluate_fixed_guard(&FixedGuard {
            name: "pending-guard",
            result: Ok(Verdict::PendingApproval),
        });
        assert_eq!(
            pending.reason.as_deref(),
            Some("guard \"pending-guard\" denied the request")
        );
    }

    #[test]
    fn guard_projection_preserves_fail_closed_error_reason() {
        let verdict = evaluate_fixed_guard(&FixedGuard {
            name: "error-guard",
            result: Err(KernelCoreError::ConstraintError {
                reason: "projection failure".to_string(),
            }),
        });

        assert_eq!(
            verdict.reason.as_deref(),
            Some(
                "guard \"error-guard\" error (fail-closed): constraint evaluation failed: projection failure"
            )
        );
    }

    #[test]
    fn basic_evaluators_accept_a_connected_plain_delegation() {
        let issuer = Keypair::generate();
        let token = delegated_capability(&issuer, &Keypair::generate(), "parent");
        check_basic_delegation(&issuer, &token, None);
    }

    // Simulate a trusted issuer that signed a malformed chain outside the
    // ordinary issuance API. Require a genuine outer signature in every case.
    fn resign(issuer: &Keypair, token: &mut CapabilityToken) {
        token.signature = sign_wrapped(
            &capability_signer(issuer),
            CHIO_CAPABILITY_SCHEMA,
            &token.signing_body(),
        )
        .expect("sign outer body")
        .0
        .signature;
    }

    fn check_basic_delegation(issuer: &Keypair, token: &CapabilityToken, refusal: Option<&str>) {
        struct AdmissionGuard {
            may_run: bool,
        }
        impl Guard for AdmissionGuard {
            fn name(&self) -> &str {
                "admission-guard"
            }

            fn evidence_declaration(&self) -> crate::GuardEvidenceDeclaration {
                crate::GuardEvidenceDeclaration::SAFE
            }

            fn evaluate(&self, _: &GuardContext<'_>) -> Result<Verdict, KernelCoreError> {
                assert!(self.may_run, "guard reached before delegation refusal");
                Ok(Verdict::Allow)
            }
        }
        assert!(token
            .verify_signature(&issuer.public_key())
            .expect("outer signature"));
        let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
        let mut call = request();
        call.agent_id = token.subject.to_hex();
        assert_eq!(resolve_matched_grant_index(&token.scope, &call), Ok(0));
        let clock = crate::FixedClock::new(150);
        let guard = AdmissionGuard {
            may_run: refusal.is_none(),
        };
        let guards: [&dyn Guard; 1] = [&guard];
        let input = || EvaluateInput {
            request: &call,
            capability: token,
            keys: &keys,
            clock: &clock,
            guards: &guards,
            session_filesystem_roots: None,
        };
        let mut budgets = InMemoryBudgetRegistry::new();
        budgets
            .register_parent("parent".to_string(), MAX_BUDGET_SHARE_BPS)
            .expect("register parent");
        for verdict in [
            evaluate(input()),
            evaluate_with_budgets(input(), &mut budgets),
        ] {
            if let Some(reason) = refusal {
                assert!(verdict.is_deny(), "{verdict:?}");
                assert!(
                    verdict
                        .reason
                        .as_deref()
                        .is_some_and(|s| s.contains(reason)),
                    "{verdict:?}"
                );
                assert!(verdict.verified.is_none());
                assert_eq!(verdict.matched_grant_index, None);
            } else {
                assert!(verdict.is_allow(), "{verdict:?}");
                assert_eq!(verdict.matched_grant_index, Some(0));
            }
        }
        let split = budgets.split("parent").expect("registered parent");
        if refusal.is_some() {
            assert_eq!(split.child_count(), 0);
            assert_eq!(split.current_total_child_bps(), Ok(0));
        } else {
            assert_eq!(split.child_count(), 1);
            assert_eq!(
                split.current_total_child_bps(),
                Ok(u32::from(MAX_BUDGET_SHARE_BPS))
            );
        }
    }

    #[test]
    fn basic_evaluators_check_final_subject_and_each_link_before_admission() {
        let issuer = Keypair::generate();
        let delegator = Keypair::generate();
        let valid = delegated_by(&issuer, &Keypair::generate(), "parent", &delegator);
        let mut wrong = valid.clone();
        wrong.subject = Keypair::generate().public_key().id();
        assert_ne!(wrong.subject, wrong.delegation_chain[0].delegatee);
        resign(&issuer, &mut wrong);
        check_basic_delegation(&issuer, &wrong, Some("final delegatee does not match"));

        let mut tampered = valid.clone();
        tampered.delegation_chain[0].timestamp = 99;
        assert!(!tampered.delegation_chain[0]
            .verify_signature(&delegator.public_key())
            .expect("link verdict"));
        resign(&issuer, &mut tampered);
        check_basic_delegation(
            &issuer,
            &tampered,
            Some("signature invalid at link index 0"),
        );

        let mut late = valid;
        let mut body = late.delegation_chain[0].body();
        body.timestamp = late.issued_at + 1;
        late.delegation_chain[0] =
            DelegationLink::sign(body, &subject_signer(&delegator)).expect("late link");
        resign(&issuer, &mut late);
        check_basic_delegation(
            &issuer,
            &late,
            Some("token issuance precedes final delegation link"),
        );
    }

    #[test]
    fn basic_evaluators_refuse_disconnected_but_individually_signed_links() {
        let issuer = Keypair::generate();
        let first = Keypair::generate();
        let second = Keypair::generate();
        let mut token = delegated_by(&issuer, &Keypair::generate(), "parent", &second);
        let mut body = token.delegation_chain[0].body();
        body.capability_id = "earlier-parent".to_string();
        body.delegator = first.public_key().id();
        body.delegatee = Keypair::generate().public_key().id();
        assert_ne!(body.delegatee, second.public_key().id());
        let link =
            DelegationLink::sign(body, &subject_signer(&first)).expect("signed earlier link");
        token.delegation_chain.insert(0, link);
        token.keys = Some(
            KeySet::from_untrusted_keys([first.public_key(), second.public_key()])
                .expect("both delegators"),
        );
        resign(&issuer, &mut token);
        check_basic_delegation(
            &issuer,
            &token,
            Some("link 1 delegator does not match link 0 delegatee"),
        );
    }

    #[test]
    fn basic_evaluators_refuse_an_invoke_only_grant_despite_unrelated_delegate() {
        let issuer = Keypair::generate();
        let delegator = Keypair::generate();
        let mut token = delegated_by(&issuer, &Keypair::generate(), "parent", &delegator);
        let mut other = grant("srv-b", "other");
        other.operations.push(Operation::Delegate);
        token.scope.grants = vec![grant("srv-a", "echo"), other];
        let mut body = token.delegation_chain[0].body();
        body.scope_hash = scope_hash(&token.scope).expect("mixed scope");
        token.delegation_chain[0] =
            DelegationLink::sign(body, &subject_signer(&delegator)).expect("matching scope");
        resign(&issuer, &mut token);
        check_basic_delegation(&issuer, &token, Some("authorizes delegation"));
    }

    #[test]
    fn budget_admission_waits_until_subject_scope_and_guards_allow() {
        let issuer = Keypair::generate();
        let subject = Keypair::generate();
        let wrong_agent = Keypair::generate();
        let parent_capability_id = "parent-capability";
        let capability = delegated_capability(&issuer, &subject, parent_capability_id);
        let mut request = request();
        request.agent_id = wrong_agent.public_key().id().to_hex();
        let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
        let clock = crate::FixedClock::new(150);
        let guards: [&dyn Guard; 0] = [];
        let mut budgets = InMemoryBudgetRegistry::new();
        if let Err(error) =
            budgets.register_parent(parent_capability_id.to_string(), MAX_BUDGET_SHARE_BPS)
        {
            panic!("failed to register parent budget split: {error:?}");
        }

        let verdict = evaluate_with_budgets(
            EvaluateInput {
                request: &request,
                capability: &capability,
                keys: &keys,
                clock: &clock,
                guards: &guards,
                session_filesystem_roots: None,
            },
            &mut budgets,
        );

        assert!(verdict.is_deny());
        let expected = KernelCoreError::SubjectMismatch {
            expected: subject.public_key().id(),
            actual: request.agent_id.clone(),
        }
        .deny_reason();
        assert_eq!(verdict.reason.as_deref(), Some(expected.as_str()));
        let split = match budgets.split(parent_capability_id) {
            Some(split) => split,
            None => panic!("registered parent budget split was missing"),
        };
        assert_eq!(split.current_total_child_bps(), Ok(0));
        assert_eq!(split.child_count(), 0);
    }

    #[test]
    fn full_budget_admission_waits_until_subject_scope_and_guards_allow() {
        let issuer = Keypair::generate();
        let subject = Keypair::generate();
        let wrong_agent = Keypair::generate();
        let parent_capability_id = "parent-capability-full";
        let capability = delegated_capability(&issuer, &subject, parent_capability_id);
        let mut request = request();
        request.agent_id = wrong_agent.public_key().id().to_hex();
        let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
        let clock = crate::FixedClock::new(150);
        let guards: [&dyn Guard; 0] = [];
        let peer = CapabilityNegotiation::t1_default();
        let issuer_id = issuer.public_key().id();
        let authorized = scope_hash(&delegated_scope()).expect("delegation policy");
        let trust_roots = |candidate: &KeyId| (*candidate == issuer_id).then(|| authorized.clone());
        let mut budgets = InMemoryBudgetRegistry::new();
        if let Err(error) =
            budgets.register_parent(parent_capability_id.to_string(), MAX_BUDGET_SHARE_BPS)
        {
            panic!("failed to register parent budget split: {error:?}");
        }

        let verdict = evaluate_full(
            EvaluateInput {
                request: &request,
                capability: &capability,
                keys: &keys,
                clock: &clock,
                guards: &guards,
                session_filesystem_roots: None,
            },
            &peer,
            &trust_roots,
            &mut budgets,
        );

        assert!(verdict.is_deny());
        let expected = KernelCoreError::SubjectMismatch {
            expected: subject.public_key().id(),
            actual: request.agent_id.clone(),
        }
        .deny_reason();
        assert_eq!(verdict.reason.as_deref(), Some(expected.as_str()));
        let split = match budgets.split(parent_capability_id) {
            Some(split) => split,
            None => panic!("registered parent budget split was missing"),
        };
        assert_eq!(split.current_total_child_bps(), Ok(0));
        assert_eq!(split.child_count(), 0);
    }

    #[test]
    fn full_denies_aggregate_budget_until_enforcement_is_available() {
        let issuer = Keypair::generate();
        let subject = Keypair::generate();
        let capability = match CapabilityToken::sign(
            CapabilityTokenBody {
                id: "aggregate-not-enforced".to_string(),
                issuer: issuer.public_key().id(),
                subject: subject.public_key().id(),
                scope: ChioScope {
                    grants: vec![grant("srv-a", "echo")],
                    ..ChioScope::default()
                },
                issued_at: 100,
                expires_at: 200,
                delegation_chain: vec![],
                aggregate_invocation_budget: Some(AggregateInvocationBudget {
                    scope: AggregateInvocationScope::Capability,
                    max_invocations: 1,
                    root_binding: None,
                }),
            },
            &capability_signer(&issuer),
        ) {
            Ok(capability) => capability,
            Err(error) => panic!("failed to sign aggregate capability: {error}"),
        };
        let mut request = request();
        request.agent_id = subject.public_key().id().to_hex();
        let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
        let clock = crate::FixedClock::new(150);
        let guards: [&dyn Guard; 0] = [];
        let mut peer = CapabilityNegotiation::v1_default();
        peer.features
            .insert(AGGREGATE_INVOCATION_BUDGET.to_string(), true);
        let issuer_id = issuer.public_key().id();
        let authorized = scope_hash(&ChioScope {
            grants: vec![grant("srv-a", "echo")],
            ..ChioScope::default()
        })
        .expect("authorized direct scope");
        let trust_roots = |candidate: &KeyId| (*candidate == issuer_id).then(|| authorized.clone());
        let mut budgets = InMemoryBudgetRegistry::new();

        let verdict = evaluate_full(
            EvaluateInput {
                request: &request,
                capability: &capability,
                keys: &keys,
                clock: &clock,
                guards: &guards,
                session_filesystem_roots: None,
            },
            &peer,
            &trust_roots,
            &mut budgets,
        );

        assert!(verdict.is_deny());
        assert!(verdict.reason.as_deref().is_some_and(|reason| reason
            .contains("unsupported on this runtime: aggregate invocation enforcement")));
    }

    fn evaluate_direct(
        issuer: &Keypair,
        capability: &CapabilityToken,
        agent_id: &str,
    ) -> EvaluationVerdict {
        let mut request = request();
        request.agent_id = agent_id.to_string();
        let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
        let clock = crate::FixedClock::new(150);
        let guards: [&dyn Guard; 0] = [];
        evaluate(EvaluateInput {
            request: &request,
            capability,
            keys: &keys,
            clock: &clock,
            guards: &guards,
            session_filesystem_roots: None,
        })
    }

    #[test]
    fn agent_id_not_in_strict_key_id_hex_is_refused() {
        let issuer = Keypair::generate();
        let subject = Keypair::generate();
        let capability = direct_capability(&issuer, &subject);
        let strict_subject_id = subject.public_key().id().to_hex();
        let allowed = evaluate_direct(&issuer, &capability, &strict_subject_id);
        assert!(allowed.is_allow(), "control: the strict id is admitted");

        let malformed = [
            strict_subject_id.to_uppercase(),
            alloc::format!("0x{strict_subject_id}"),
            strict_subject_id[..63].to_string(),
            alloc::format!("{strict_subject_id}0"),
            subject.public_key().to_text(),
            alloc::format!(" {strict_subject_id}"),
            String::new(),
        ];
        for agent_id in malformed {
            let verdict = evaluate_direct(&issuer, &capability, &agent_id);
            assert!(
                verdict.is_deny(),
                "malformed agent id {agent_id:?} admitted"
            );
            let expected = KernelCoreError::SubjectMismatch {
                expected: subject.public_key().id(),
                actual: agent_id.clone(),
            }
            .deny_reason();
            assert_eq!(verdict.reason.as_deref(), Some(expected.as_str()));
            assert_eq!(verdict.matched_grant_index, None);
        }
    }

    #[test]
    fn agent_id_of_another_key_is_refused() {
        let issuer = Keypair::generate();
        let subject = Keypair::generate();
        let other = Keypair::generate();
        let capability = direct_capability(&issuer, &subject);
        let expected_suffix = alloc::format!(
            "does not match capability subject {}",
            subject.public_key().id().to_hex()
        );

        for agent in [&other, &issuer] {
            let verdict = evaluate_direct(&issuer, &capability, &agent.public_key().id().to_hex());
            assert!(verdict.is_deny());
            assert!(verdict
                .reason
                .as_deref()
                .is_some_and(|reason| reason.ends_with(&expected_suffix)));
        }
    }

    #[test]
    fn security_bound_flag_comes_from_the_verified_capability() {
        use chio_core_types::capability::caveat::{
            CapabilitySecurityBinding, CAPABILITY_SECURITY_BINDING_SCHEMA,
        };

        let issuer = Keypair::generate();
        let subject = Keypair::generate();
        let binding = CapabilitySecurityBinding {
            schema: CAPABILITY_SECURITY_BINDING_SCHEMA.to_string(),
            tenant_id: "tenant-a".to_string(),
            lineage_id: "lineage-a".to_string(),
            session_id: "session-a".to_string(),
            principal_id: subject.public_key().id().to_hex(),
            isolation_epoch_id: "epoch-a".to_string(),
            context_generation: 1,
            workload_id: "workload-a".to_string(),
            server_id: "srv-a".to_string(),
            workload_signer_public_key: issuer.public_key().to_text(),
        };
        let bound = CapabilityToken::sign_with_security_binding(
            CapabilityTokenBody {
                id: "bound-capability".to_string(),
                issuer: issuer.public_key().id(),
                subject: subject.public_key().id(),
                scope: ChioScope {
                    grants: vec![grant("srv-a", "echo")],
                    resource_grants: vec![],
                    prompt_grants: vec![],
                },
                issued_at: 100,
                expires_at: 200,
                delegation_chain: vec![],
                aggregate_invocation_budget: None,
            },
            binding,
            &capability_signer(&issuer),
        )
        .unwrap();
        let keys = PinnedRoleKeys::pinned(AuthorityRole::Capability, [issuer.public_key()]);
        let clock = crate::FixedClock::new(150);

        // The verifier records the binding of the token it verified.
        let verified = crate::verify_capability(&bound, &keys, &clock).unwrap();
        let SecurityBindingState::Bound(signed) = verified.security_binding() else {
            panic!("expected a verified security binding");
        };
        assert_eq!(
            Some(signed.as_ref()),
            bound.security_binding().unwrap().as_ref()
        );
        let unbound = direct_capability(&issuer, &subject);
        let verified_unbound = crate::verify_capability(&unbound, &keys, &clock).unwrap();
        assert_eq!(
            verified_unbound.security_binding(),
            &SecurityBindingState::Absent
        );

        // The post-verify step reads the verified flag, not the token: the
        // unbound token with a verified value that says "bound" is refused.
        let mut request = request();
        request.agent_id = subject.public_key().id().to_hex();
        let guards: [&dyn Guard; 0] = [];
        let input = || EvaluateInput {
            request: &request,
            capability: &unbound,
            keys: &keys,
            clock: &clock,
            guards: &guards,
            session_filesystem_roots: None,
        };
        let mut budgets = NoopBudgetRegistry;
        assert!(
            finish_verified_evaluation(input(), verified_unbound.clone(), &mut budgets).is_allow()
        );
        let mut flagged = verified_unbound;
        flagged.set_security_binding_for_test(verified.security_binding().clone());
        let verdict = finish_verified_evaluation(input(), flagged, &mut budgets);
        assert!(verdict.is_deny());
        assert!(verdict.verified.is_none());
        assert!(verdict
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("authenticated security context")));

        // The bound token itself is refused on the public path.
        request.agent_id = subject.public_key().id().to_hex();
        let verdict = evaluate(EvaluateInput {
            request: &request,
            capability: &bound,
            keys: &keys,
            clock: &clock,
            guards: &guards,
            session_filesystem_roots: None,
        });
        assert!(verdict.is_deny());
    }
}
