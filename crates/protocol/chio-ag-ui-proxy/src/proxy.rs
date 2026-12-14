//! Core proxy logic for validating capability tokens on UI-facing events.

mod budget;
mod classify;
mod clock;
mod config;
mod core;
mod decision;
mod helpers;

pub use config::{AdmittedChildBudget, AgUiProxyConfig, ParentBudgetSnapshot};
pub use core::AgUiProxy;
pub use decision::{AgUiProxyError, ProxyDecision};

const AG_UI_SERVER_ID: &str = "ag-ui";

#[cfg(test)]
mod tests {
    use super::budget::build_budget_registry;
    use super::*;
    use crate::event::{AgUiEvent, EventClassification, EventType, TargetComponent};
    use crate::transport::{Transport, TransportKind};
    use chio_core::capability::{
        aggregate_invocation::{AggregateInvocationBudget, AggregateInvocationScope},
        attenuation::{delegate, scope_hash, DelegationLink, DelegationLinkBody, DelegationParent},
        features::{
            CapabilityNegotiation, AGGREGATE_INVOCATION_BUDGET, CUMULATIVE_APPROVAL_BUDGET,
        },
        scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    };
    use chio_core::crypto::{AuthorityRole, KeyId, KeySet, Keypair, RoleSigner};
    use chio_core::delegation_receipt::ScopeAttenuation;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn make_event(classification: EventClassification) -> AgUiEvent {
        let event_type = match classification {
            EventClassification::Display => EventType::TextStream,
            EventClassification::Mutate => EventType::StateUpdate,
            EventClassification::Navigate => EventType::Navigation,
            EventClassification::Create | EventClassification::Destroy => EventType::Lifecycle,
            EventClassification::Submit => EventType::FormAction,
            EventClassification::Alert => EventType::Notification,
        };
        AgUiEvent {
            event_id: "evt-test".to_string(),
            timestamp: 1700000000,
            agent_id: "agent-1".to_string(),
            session_id: Some("sess-1".to_string()),
            event_type,
            target: Some(TargetComponent {
                component_type: "chat".to_string(),
                component_id: None,
            }),
            classification,
            payload: serde_json::json!({"text": "hi"}),
        }
    }

    fn make_event_with_type(
        event_type: EventType,
        classification: EventClassification,
    ) -> AgUiEvent {
        AgUiEvent {
            event_type,
            classification,
            ..make_event(EventClassification::Display)
        }
    }

    fn role(key: &Keypair, role: AuthorityRole) -> RoleSigner {
        RoleSigner::new(role, Arc::new(key.clone()))
    }

    fn token_body(
        id: &str,
        issuer: &Keypair,
        subject: KeyId,
        scope: ChioScope,
        issued_at: u64,
    ) -> CapabilityTokenBody {
        CapabilityTokenBody {
            id: id.to_string(),
            issuer: issuer.public_key().id(),
            subject,
            scope,
            issued_at,
            expires_at: u64::MAX,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        }
    }

    /// A grant for `tool_name` bound to the test session and chat component,
    /// plus `extra` constraints.
    fn event_scope(tool_name: &str, extra: Vec<Constraint>) -> ChioScope {
        let mut constraints = vec![
            Constraint::Custom("session_id".to_string(), "sess-1".to_string()),
            Constraint::Custom("target_component_type".to_string(), "chat".to_string()),
        ];
        constraints.extend(extra);
        ChioScope {
            grants: vec![ToolGrant {
                server_id: AG_UI_SERVER_ID.to_string(),
                tool_name: tool_name.to_string(),
                operations: vec![Operation::Invoke],
                constraints,
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            resource_grants: vec![],
            prompt_grants: vec![],
        }
    }

    fn submit_scope() -> ChioScope {
        event_scope("submit", vec![])
    }

    fn component_scope(component_id: &str) -> ChioScope {
        event_scope(
            "submit",
            vec![Constraint::Custom(
                "target_component_id".to_string(),
                component_id.to_string(),
            )],
        )
    }

    fn event_id_scope(event_id: &str) -> ChioScope {
        event_scope(
            "submit",
            vec![Constraint::Custom(
                "event_id".to_string(),
                event_id.to_string(),
            )],
        )
    }

    /// Trust `issuer` for the Capability role with `scope` as its pinned root.
    fn trusted_config(issuer: &Keypair, scope: &ChioScope) -> AgUiProxyConfig {
        AgUiProxyConfig {
            trusted_issuers: vec![issuer.public_key()],
            capability_trust_roots: BTreeMap::from([(
                issuer.public_key().id(),
                scope_hash(scope).unwrap(),
            )]),
            ..Default::default()
        }
    }

    fn block_reason(decision: &ProxyDecision) -> &str {
        match decision {
            ProxyDecision::Block { reason } => reason,
            ProxyDecision::Forward => "",
        }
    }

    /// An empty-scope capability from an issuer no proxy trusts.
    fn make_capability() -> CapabilityToken {
        let issuer = Keypair::generate();
        CapabilityToken::sign(
            token_body(
                "cap-test",
                &issuer,
                Keypair::generate().public_key().id(),
                ChioScope::default(),
                0,
            ),
            &role(&issuer, AuthorityRole::Capability),
        )
        .unwrap()
    }

    fn sign_scoped(issuer: &Keypair, id: &str, scope: ChioScope) -> CapabilityToken {
        CapabilityToken::sign(
            token_body(id, issuer, Keypair::generate().public_key().id(), scope, 0),
            &role(issuer, AuthorityRole::Capability),
        )
        .unwrap()
    }

    fn make_scoped_capability(issuer: &Keypair, tool_name: &str) -> CapabilityToken {
        sign_scoped(issuer, "cap-scoped", event_scope(tool_name, vec![]))
    }

    /// A capability `child_id` delegated once from `parent_id` without narrowing `scope`.
    fn sign_delegated(
        issuer: &Keypair,
        child_id: &str,
        parent_id: &str,
        scope: ChioScope,
    ) -> CapabilityToken {
        let delegator = Keypair::generate();
        let delegatee = Keypair::generate().public_key().id();
        let parent_link = DelegationLink::sign(
            DelegationLinkBody {
                capability_id: parent_id.to_string(),
                delegator: delegator.public_key().id(),
                delegatee,
                attenuations: vec![],
                timestamp: 0,
                scope_hash: scope_hash(&scope).unwrap(),
                aggregate_budget: None,
                cumulative_approval: None,
            },
            &role(&delegator, AuthorityRole::Subject),
        )
        .unwrap();
        let mut body = token_body(child_id, issuer, delegatee, scope, 0);
        body.delegation_chain = vec![parent_link];
        CapabilityToken::sign_with_keys(
            body,
            KeySet::from_untrusted_keys([delegator.public_key()]).unwrap(),
            &role(issuer, AuthorityRole::Capability),
        )
        .unwrap()
    }

    fn make_delegated_scoped_capability(
        issuer: &Keypair,
        tool_name: &str,
        child_id: &str,
        parent_id: &str,
    ) -> CapabilityToken {
        sign_delegated(issuer, child_id, parent_id, event_scope(tool_name, vec![]))
    }

    fn parent_budget_snapshot(parent_id: &str) -> ParentBudgetSnapshot {
        ParentBudgetSnapshot {
            parent_token_id: parent_id.to_string(),
            parent_share_bps: 10_000,
            admitted_children: vec![],
        }
    }

    fn oversubscribed_budget_snapshot(parent_id: &str) -> ParentBudgetSnapshot {
        ParentBudgetSnapshot {
            parent_token_id: parent_id.to_string(),
            parent_share_bps: 10_000,
            admitted_children: vec![AdmittedChildBudget {
                child_token_id: "cap-sibling".to_string(),
                share_bps: 1,
            }],
        }
    }

    #[test]
    fn budget_registry_builder_rejects_invalid_parent_snapshot() {
        let error = build_budget_registry(&[ParentBudgetSnapshot {
            parent_token_id: "cap-parent-invalid".to_string(),
            parent_share_bps: 10_001,
            admitted_children: vec![],
        }])
        .expect_err("invalid parent share should fail closed");

        assert!(error
            .to_string()
            .contains("budget registry failed: parent budget snapshot"));
    }

    #[test]
    fn permissive_constructor_with_invalid_budget_snapshot_still_fails_closed_on_delegation() {
        let issuer = Keypair::generate();
        let proxy = AgUiProxy::new(AgUiProxyConfig {
            parent_budget_snapshots: vec![ParentBudgetSnapshot {
                parent_token_id: "cap-parent-invalid".to_string(),
                parent_share_bps: 10_001,
                admitted_children: vec![],
            }],
            ..trusted_config(&issuer, &submit_scope())
        });
        let event = make_event(EventClassification::Submit);
        let cap = make_delegated_scoped_capability(
            &issuer,
            "submit",
            "cap-child-invalid-parent",
            "cap-parent-invalid",
        );
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-invalid-budget-snapshot".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy.evaluate(&event, Some(&cap), &mut transport).unwrap();

        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert!(block_reason(&decision).contains("sibling-sum budget"));
        assert_eq!(transport.events_blocked, 1);
    }

    fn proxy_with_trusted_issuer(issuer: &Keypair, scope: &ChioScope) -> AgUiProxy {
        AgUiProxy::new(trusted_config(issuer, scope))
    }

    fn cumulative_constraint(
        threshold_units: u64,
        root_binding: Option<
            chio_core::capability::cumulative_approval::CumulativeApprovalRootBinding,
        >,
    ) -> Constraint {
        Constraint::RequireCumulativeApprovalAbove {
            threshold: MonetaryAmount {
                units: threshold_units,
                currency: "USD".to_string(),
            },
            approval_budget_id: "budget-1".to_string(),
            approval_budget_epoch: 1,
            cumulative_approval_root_binding: root_binding.map(Box::new),
        }
    }

    fn cumulative_ag_ui_scope(
        delegable: bool,
        threshold_units: u64,
        root_binding: Option<
            chio_core::capability::cumulative_approval::CumulativeApprovalRootBinding,
        >,
    ) -> ChioScope {
        let mut operations = vec![Operation::Invoke];
        if delegable {
            operations.push(Operation::Delegate);
        }
        ChioScope {
            grants: vec![ToolGrant {
                server_id: AG_UI_SERVER_ID.to_string(),
                tool_name: "submit".to_string(),
                operations,
                constraints: vec![
                    Constraint::Custom("session_id".to_string(), "sess-1".to_string()),
                    Constraint::Custom("target_component_type".to_string(), "chat".to_string()),
                    cumulative_constraint(threshold_units, root_binding),
                ],
                max_invocations: None,
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            resource_grants: vec![],
            prompt_grants: vec![],
        }
    }

    fn cumulative_family_fixture(
    ) -> TestResult<(Keypair, CapabilityToken, CapabilityToken, CapabilityToken)> {
        let issuer = Keypair::generate();
        let signer = role(&issuer, AuthorityRole::Capability);
        let root_subject = Keypair::generate();
        let delegatee = Keypair::generate();
        let root_body = token_body(
            "cap-ag-ui-cumulative-root",
            &issuer,
            root_subject.public_key().id(),
            cumulative_ag_ui_scope(true, 100, None),
            1_700_000_000,
        );
        let root =
            CapabilityToken::sign_cumulative_approval_family_root(root_body.clone(), &signer)?;
        let binding = root
            .scope
            .grants
            .first()
            .and_then(|grant| grant.constraints.last())
            .and_then(Constraint::cumulative_approval_root_binding)
            .cloned()
            .ok_or_else(|| std::io::Error::other("cumulative root binding missing"))?;
        let issuer_key = issuer.public_key();
        let trusted_scope_hash = scope_hash(&root.scope)?;
        let parent = DelegationParent {
            token: &root,
            issuer_key: &issuer_key,
            trusted_scope_hash: &trusted_scope_hash,
        };
        let mut child_body = token_body(
            "cap-ag-ui-cumulative-child",
            &issuer,
            delegatee.public_key().id(),
            cumulative_ag_ui_scope(false, 80, Some(binding)),
            1_700_000_001,
        );
        let receipt = delegate(
            parent,
            &child_body.scope,
            &role(&root_subject, AuthorityRole::Subject),
            &delegatee.public_key(),
            ScopeAttenuation::empty(),
            1_700_000_001,
            [14_u8; 16],
        )?;
        child_body.delegation_chain = receipt.complete_chain();
        let child = CapabilityToken::sign_cumulative_descendant(
            child_body,
            KeySet::from_untrusted_keys([root_subject.public_key()])?,
            parent,
            &signer,
        )?;

        let mut wrong_root_body = root_body;
        wrong_root_body.id = "cap-ag-ui-cumulative-wrong-root".to_string();
        wrong_root_body.subject = Keypair::generate().public_key().id();
        let wrong_root =
            CapabilityToken::sign_cumulative_approval_family_root(wrong_root_body, &signer)?;
        Ok((issuer, root, child, wrong_root))
    }

    #[test]
    fn aggregate_capability_is_blocked_until_enforcement_is_available() {
        let issuer = Keypair::generate();
        let capability = CapabilityToken::sign_aggregate_family_root(
            token_body(
                "cap-scoped",
                &issuer,
                Keypair::generate().public_key().id(),
                submit_scope(),
                0,
            ),
            1,
            &role(&issuer, AuthorityRole::Capability),
        )
        .unwrap();
        assert!(matches!(
            capability.aggregate_invocation_budget,
            Some(AggregateInvocationBudget {
                scope: AggregateInvocationScope::Capability,
                max_invocations: 1,
                ..
            })
        ));
        let mut peer_capabilities = CapabilityNegotiation::v1_default();
        peer_capabilities
            .features
            .insert(AGGREGATE_INVOCATION_BUDGET.to_string(), true);
        let proxy = AgUiProxy::new(AgUiProxyConfig {
            peer_capabilities,
            ..trusted_config(&issuer, &capability.scope)
        });
        let event = make_event(EventClassification::Submit);
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-aggregate-unavailable".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy
            .evaluate(&event, Some(&capability), &mut transport)
            .unwrap();

        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert!(block_reason(&decision).contains("aggregate invocation enforcement is unavailable"));
        assert_eq!(transport.events_blocked, 1);
    }

    #[test]
    fn cumulative_family_requires_matching_signed_root() -> TestResult {
        let (issuer, root, child, wrong_root) = cumulative_family_fixture()?;
        let mut peer_capabilities = CapabilityNegotiation::v1_default();
        peer_capabilities
            .features
            .insert(CUMULATIVE_APPROVAL_BUDGET.to_string(), true);
        let cases = [
            (
                "valid",
                Some(root.clone()),
                "cumulative approval enforcement is unavailable",
            ),
            ("missing", None, "capability rejected by chain binding"),
            (
                "mismatched",
                Some(wrong_root),
                "capability rejected by chain binding",
            ),
        ];

        for (name, supplied_root, expected) in cases {
            let mut capability_family_roots = BTreeMap::new();
            if let Some(supplied_root) = supplied_root {
                capability_family_roots.insert(root.id.clone(), supplied_root);
            }
            let proxy = AgUiProxy::try_new(AgUiProxyConfig {
                peer_capabilities: peer_capabilities.clone(),
                capability_family_roots,
                parent_budget_snapshots: vec![parent_budget_snapshot(&root.id)],
                ..trusted_config(&issuer, &root.scope)
            })?;
            let mut transport = Transport::new(
                TransportKind::WebSocket,
                format!("ws-cumulative-{name}"),
                "agent-1".to_string(),
            );
            let decision = proxy.evaluate(
                &make_event(EventClassification::Submit),
                Some(&child),
                &mut transport,
            )?;

            assert!(matches!(decision, ProxyDecision::Block { .. }));
            let reason = block_reason(&decision);
            assert!(reason.contains(expected), "{name}: {reason}");
        }
        Ok(())
    }

    #[test]
    fn display_event_blocked_without_capability_by_default() {
        let proxy = AgUiProxy::new(AgUiProxyConfig::default());
        let event = make_event(EventClassification::Display);
        let mut transport = Transport::new(
            TransportKind::Sse,
            "conn-1".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy.evaluate(&event, None, &mut transport).unwrap();
        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert_eq!(transport.events_blocked, 1);
    }

    #[test]
    fn display_event_allowed_when_configured() {
        let config = AgUiProxyConfig {
            allow_display_without_capability: true,
            ..Default::default()
        };
        let proxy = AgUiProxy::new(config);
        let event = make_event(EventClassification::Display);
        let mut transport = Transport::new(
            TransportKind::Sse,
            "conn-1".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy.evaluate(&event, None, &mut transport).unwrap();
        assert_eq!(decision, ProxyDecision::Forward);
        assert_eq!(transport.events_forwarded, 1);
    }

    #[test]
    fn display_event_rejects_untrusted_capability_by_default() {
        let proxy = AgUiProxy::new(AgUiProxyConfig::default());
        let event = make_event(EventClassification::Display);
        let cap = make_capability();
        let mut transport = Transport::new(
            TransportKind::Sse,
            "conn-display-untrusted".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy.evaluate(&event, Some(&cap), &mut transport).unwrap();

        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert_eq!(transport.events_blocked, 1);
        assert!(block_reason(&decision).contains("issuer is not trusted"));
    }

    #[test]
    fn display_event_requires_display_scope_when_capability_supplied() {
        let issuer = Keypair::generate();
        let proxy = proxy_with_trusted_issuer(&issuer, &submit_scope());
        let event = make_event(EventClassification::Display);
        let submit_cap = make_scoped_capability(&issuer, "submit");
        let mut transport = Transport::new(
            TransportKind::Sse,
            "conn-display-wrong-scope".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy
            .evaluate(&event, Some(&submit_cap), &mut transport)
            .unwrap();

        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert_eq!(transport.events_blocked, 1);
        assert!(block_reason(&decision).contains("scope does not authorize"));
    }

    #[test]
    fn proxy_rejects_empty_event_id_before_receipt() {
        let config = AgUiProxyConfig {
            allow_display_without_capability: true,
            ..Default::default()
        };
        let proxy = AgUiProxy::new(config);
        let event = AgUiEvent {
            event_id: "  ".to_string(),
            ..make_event(EventClassification::Display)
        };
        let mut transport = Transport::new(
            TransportKind::Sse,
            "conn-empty-event-id".to_string(),
            "agent-1".to_string(),
        );

        let err = proxy
            .evaluate(&event, None, &mut transport)
            .expect_err("empty event_id must fail before evaluation");
        assert_eq!(
            err.to_string(),
            "invalid event: event_id must be a non-empty string"
        );
        assert_eq!(transport.total_events(), 0);
    }

    #[test]
    fn proxy_rejects_empty_target_component_before_receipt() {
        let config = AgUiProxyConfig {
            allow_display_without_capability: true,
            ..Default::default()
        };
        let proxy = AgUiProxy::new(config);
        let event = AgUiEvent {
            target: Some(TargetComponent {
                component_type: " ".to_string(),
                component_id: Some("composer".to_string()),
            }),
            ..make_event(EventClassification::Display)
        };
        let mut transport = Transport::new(
            TransportKind::Sse,
            "conn-empty-target".to_string(),
            "agent-1".to_string(),
        );

        let err = proxy
            .evaluate(&event, None, &mut transport)
            .expect_err("empty target component type must fail before evaluation");
        assert_eq!(
            err.to_string(),
            "invalid event: target.component_type must be a non-empty string"
        );
        assert_eq!(transport.total_events(), 0);
    }

    #[test]
    fn proxy_rejects_padded_or_control_event_identity_before_receipt() {
        let cases = vec![
            (
                "event_id",
                AgUiEvent {
                    event_id: " evt-padded ".to_string(),
                    ..make_event(EventClassification::Display)
                },
            ),
            (
                "agent_id",
                AgUiEvent {
                    agent_id: "agent\ncontrol".to_string(),
                    ..make_event(EventClassification::Display)
                },
            ),
            (
                "session_id",
                AgUiEvent {
                    session_id: Some(" sess-padded ".to_string()),
                    ..make_event(EventClassification::Display)
                },
            ),
            (
                "target.component_id",
                AgUiEvent {
                    target: Some(TargetComponent {
                        component_type: "chat".to_string(),
                        component_id: Some("composer\rcontrol".to_string()),
                    }),
                    ..make_event(EventClassification::Display)
                },
            ),
        ];

        for (field, event) in cases {
            let config = AgUiProxyConfig {
                allow_display_without_capability: true,
                ..Default::default()
            };
            let proxy = AgUiProxy::new(config);
            let mut transport = Transport::new(
                TransportKind::Sse,
                format!("conn-malformed-{field}"),
                "agent-1".to_string(),
            );

            let err = proxy
                .evaluate(&event, None, &mut transport)
                .expect_err("malformed event identity must fail before evaluation");
            assert_eq!(
                err.to_string(),
                format!(
                    "invalid event: {field} must be unpadded and contain no control characters"
                )
            );
            assert_eq!(transport.total_events(), 0);
        }
    }

    #[test]
    fn mutating_event_requires_capability() {
        let proxy = AgUiProxy::new(AgUiProxyConfig::default());
        let event = make_event(EventClassification::Mutate);
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-1".to_string(),
            "agent-1".to_string(),
        );

        // Without capability
        let decision = proxy.evaluate(&event, None, &mut transport).unwrap();
        assert!(matches!(decision, ProxyDecision::Block { .. }));

        // With an untrusted empty-scope capability
        let cap = make_capability();
        let decision = proxy.evaluate(&event, Some(&cap), &mut transport).unwrap();
        assert!(matches!(decision, ProxyDecision::Block { .. }));
    }

    #[test]
    fn restricted_event_rejects_self_signed_empty_scope_capability() {
        let proxy = AgUiProxy::new(AgUiProxyConfig::default());
        let event = make_event(EventClassification::Submit);
        let cap = make_capability();
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-2".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy.evaluate(&event, Some(&cap), &mut transport).unwrap();

        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert_eq!(transport.events_blocked, 1);
    }

    #[test]
    fn restricted_event_accepts_properly_scoped_trusted_capability() {
        let issuer = Keypair::generate();
        let proxy = proxy_with_trusted_issuer(&issuer, &submit_scope());
        let event = make_event(EventClassification::Submit);
        let cap = make_scoped_capability(&issuer, "submit");
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-3".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy.evaluate(&event, Some(&cap), &mut transport).unwrap();

        assert_eq!(decision, ProxyDecision::Forward);
        assert_eq!(transport.events_forwarded, 1);
    }

    #[test]
    fn restricted_event_accepts_delegated_capability_with_parent_budget_snapshot() {
        let issuer = Keypair::generate();
        let proxy = AgUiProxy::try_new(AgUiProxyConfig {
            parent_budget_snapshots: vec![parent_budget_snapshot("cap-parent")],
            ..trusted_config(&issuer, &submit_scope())
        })
        .unwrap();
        let event = make_event(EventClassification::Submit);
        let cap = make_delegated_scoped_capability(&issuer, "submit", "cap-child", "cap-parent");
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-delegated".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy.evaluate(&event, Some(&cap), &mut transport).unwrap();

        assert_eq!(decision, ProxyDecision::Forward);
        assert_eq!(transport.events_forwarded, 1);
    }

    #[test]
    fn restricted_event_rejects_delegated_capability_with_revoked_parent() {
        let issuer = Keypair::generate();
        let proxy = AgUiProxy::try_new(AgUiProxyConfig {
            revoked_capability_ids: vec!["cap-parent".to_string()],
            parent_budget_snapshots: vec![parent_budget_snapshot("cap-parent")],
            ..trusted_config(&issuer, &submit_scope())
        })
        .unwrap();
        let event = make_event(EventClassification::Submit);
        let cap = make_delegated_scoped_capability(&issuer, "submit", "cap-child", "cap-parent");
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-revoked-parent".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy.evaluate(&event, Some(&cap), &mut transport).unwrap();

        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert!(block_reason(&decision).contains("delegation ancestor has been revoked"));
        assert_eq!(transport.events_blocked, 1);
    }

    #[test]
    fn restricted_event_accepts_delegated_capability_after_runtime_parent_registration() {
        let issuer = Keypair::generate();
        let proxy = proxy_with_trusted_issuer(&issuer, &submit_scope());
        proxy
            .register_parent_budget("cap-parent", 10_000)
            .expect("register parent budget");
        let event = make_event(EventClassification::Submit);
        let cap = make_delegated_scoped_capability(&issuer, "submit", "cap-child", "cap-parent");
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-delegated-runtime".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy.evaluate(&event, Some(&cap), &mut transport).unwrap();

        assert_eq!(decision, ProxyDecision::Forward);
    }

    #[test]
    fn denied_delegated_event_does_not_consume_sibling_budget() {
        let issuer = Keypair::generate();
        let proxy = AgUiProxy::try_new(AgUiProxyConfig {
            parent_budget_snapshots: vec![parent_budget_snapshot("cap-parent")],
            ..trusted_config(&issuer, &submit_scope())
        })
        .unwrap();
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-delegated-scope-deny".to_string(),
            "agent-1".to_string(),
        );

        let wrong_session_event = AgUiEvent {
            event_id: "evt-wrong-session".to_string(),
            session_id: Some("sess-2".to_string()),
            ..make_event(EventClassification::Submit)
        };
        let wrong_session_cap =
            make_delegated_scoped_capability(&issuer, "submit", "cap-wrong", "cap-parent");

        let decision = proxy
            .evaluate(
                &wrong_session_event,
                Some(&wrong_session_cap),
                &mut transport,
            )
            .unwrap();

        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert_eq!(transport.events_blocked, 1);
        assert!(block_reason(&decision).contains("scope does not authorize"));

        let valid_event = AgUiEvent {
            event_id: "evt-valid-session".to_string(),
            ..make_event(EventClassification::Submit)
        };
        let valid_cap =
            make_delegated_scoped_capability(&issuer, "submit", "cap-valid", "cap-parent");

        let decision = proxy
            .evaluate(&valid_event, Some(&valid_cap), &mut transport)
            .unwrap();

        assert_eq!(decision, ProxyDecision::Forward);
        assert_eq!(transport.events_forwarded, 1);
    }

    #[test]
    fn payload_event_id_spoofing_is_denied_without_consuming_sibling_budget() {
        let issuer = Keypair::generate();
        let proxy = AgUiProxy::try_new(AgUiProxyConfig {
            parent_budget_snapshots: vec![parent_budget_snapshot("cap-parent")],
            ..trusted_config(&issuer, &event_id_scope("evt-authorized"))
        })
        .unwrap();
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-delegated-event-spoof".to_string(),
            "agent-1".to_string(),
        );

        let spoofed_event = AgUiEvent {
            event_id: "evt-spoofed".to_string(),
            payload: serde_json::json!({
                "event_id": "evt-authorized",
                "text": "spoof"
            }),
            ..make_event(EventClassification::Submit)
        };
        let spoofed_cap = sign_delegated(
            &issuer,
            "cap-spoofed",
            "cap-parent",
            event_id_scope("evt-authorized"),
        );

        let decision = proxy
            .evaluate(&spoofed_event, Some(&spoofed_cap), &mut transport)
            .unwrap();

        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert_eq!(transport.events_blocked, 1);
        assert!(block_reason(&decision).contains("scope does not authorize"));

        let valid_event = AgUiEvent {
            event_id: "evt-authorized".to_string(),
            payload: serde_json::json!({"text": "valid"}),
            ..make_event(EventClassification::Submit)
        };
        let valid_cap = sign_delegated(
            &issuer,
            "cap-valid-sibling",
            "cap-parent",
            event_id_scope("evt-authorized"),
        );

        let decision = proxy
            .evaluate(&valid_event, Some(&valid_cap), &mut transport)
            .unwrap();

        assert_eq!(decision, ProxyDecision::Forward);
        assert_eq!(transport.events_forwarded, 1);
    }

    #[test]
    fn payload_session_and_target_spoofing_is_denied_without_consuming_sibling_budget() {
        let issuer = Keypair::generate();
        let proxy = AgUiProxy::try_new(AgUiProxyConfig {
            parent_budget_snapshots: vec![parent_budget_snapshot("cap-parent")],
            ..trusted_config(&issuer, &component_scope("composer"))
        })
        .unwrap();
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-delegated-metadata-spoof".to_string(),
            "agent-1".to_string(),
        );

        let spoofed_event = AgUiEvent {
            event_id: "evt-metadata-spoof".to_string(),
            session_id: None,
            target: None,
            payload: serde_json::json!({
                "metadata": {
                    "session_id": "sess-1",
                    "target_component_type": "chat",
                    "target_component_id": "composer"
                },
                "text": "spoof"
            }),
            ..make_event(EventClassification::Submit)
        };
        let spoofed_cap = sign_delegated(
            &issuer,
            "cap-metadata-spoof",
            "cap-parent",
            component_scope("composer"),
        );

        let decision = proxy
            .evaluate(&spoofed_event, Some(&spoofed_cap), &mut transport)
            .unwrap();

        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert_eq!(transport.events_blocked, 1);
        assert!(block_reason(&decision).contains("scope does not authorize"));

        let valid_event = AgUiEvent {
            event_id: "evt-valid-metadata-sibling".to_string(),
            target: Some(TargetComponent {
                component_type: "chat".to_string(),
                component_id: Some("composer".to_string()),
            }),
            payload: serde_json::json!({"text": "valid"}),
            ..make_event(EventClassification::Submit)
        };
        let valid_cap = sign_delegated(
            &issuer,
            "cap-valid-metadata-sibling",
            "cap-parent",
            component_scope("composer"),
        );

        let decision = proxy
            .evaluate(&valid_event, Some(&valid_cap), &mut transport)
            .unwrap();

        assert_eq!(decision, ProxyDecision::Forward);
        assert_eq!(transport.events_forwarded, 1);
    }

    #[test]
    fn restricted_event_rejects_oversubscribed_delegated_sibling() {
        let issuer = Keypair::generate();
        let proxy = AgUiProxy::try_new(AgUiProxyConfig {
            parent_budget_snapshots: vec![oversubscribed_budget_snapshot("cap-parent")],
            ..trusted_config(&issuer, &submit_scope())
        })
        .unwrap();
        let event = make_event(EventClassification::Submit);
        let cap = make_delegated_scoped_capability(&issuer, "submit", "cap-child", "cap-parent");
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-delegated-oversub".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy.evaluate(&event, Some(&cap), &mut transport).unwrap();

        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert_eq!(transport.events_blocked, 1);
        assert!(block_reason(&decision).contains("sibling-sum budget"));
    }

    #[test]
    fn state_update_cannot_downgrade_classification_to_display() {
        let config = AgUiProxyConfig {
            allow_display_without_capability: true,
            ..Default::default()
        };
        let proxy = AgUiProxy::new(config);
        let event = make_event_with_type(EventType::StateUpdate, EventClassification::Display);
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-spoof".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy.evaluate(&event, None, &mut transport).unwrap();

        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert_eq!(transport.events_blocked, 1);
    }

    #[test]
    fn server_classified_restricted_event_requires_verified_capability() {
        let proxy = AgUiProxy::new(AgUiProxyConfig::default());
        let event = make_event_with_type(EventType::StateUpdate, EventClassification::Mutate);
        let cap = make_capability();
        let mut transport = Transport::new(
            TransportKind::WebSocket,
            "ws-forged-cap".to_string(),
            "agent-1".to_string(),
        );

        let decision = proxy.evaluate(&event, Some(&cap), &mut transport).unwrap();

        assert!(matches!(decision, ProxyDecision::Block { .. }));
        assert_eq!(transport.events_blocked, 1);
    }

    #[test]
    fn delivery_carrier_constraints_are_never_satisfied_by_the_proxy_path() {
        use chio_core::capability::scope::{
            FindingPurchaseMarkerV1, FindingRecoveryMarkerV1, FindingSettlementSelector,
        };

        let carrier_grant = |carrier: Constraint| ToolGrant {
            server_id: AG_UI_SERVER_ID.to_string(),
            tool_name: "submit".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![
                Constraint::Custom("session_id".to_string(), "sess-1".to_string()),
                Constraint::Custom("target_component_type".to_string(), "chat".to_string()),
                carrier,
            ],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        };
        let event = make_event(EventClassification::Submit);
        let carriers = [
            Constraint::OutputDigestSha256("aa".repeat(32)),
            Constraint::RequireFindingPurchase(Box::new(FindingPurchaseMarkerV1 {
                finding_id: "finding-1".to_string(),
                listing_id: "listing-1".to_string(),
                settlement: FindingSettlementSelector::LocalReversibleHold,
            })),
            Constraint::RequireFindingRecovery(Box::new(FindingRecoveryMarkerV1 {
                recovery_id: "recovery-1".to_string(),
                finding_id: "finding-1".to_string(),
                listing_id: "listing-1".to_string(),
                original_capability_id: "capability-1".to_string(),
                original_delivery_receipt_id: "receipt-1".to_string(),
                purchase_key: "purchase-1".to_string(),
                max_recoveries: 1,
            })),
        ];
        for carrier in carriers {
            let grant = carrier_grant(carrier.clone());
            assert!(
                !super::helpers::grant_binds_event(&grant, &event),
                "the proxy cannot enforce {carrier:?} and must not treat it as satisfied"
            );
        }

        // The same grant without a carrier binds, so the denial above is
        // attributable to the carrier alone.
        let unconstrained = ToolGrant {
            constraints: vec![
                Constraint::Custom("session_id".to_string(), "sess-1".to_string()),
                Constraint::Custom("target_component_type".to_string(), "chat".to_string()),
            ],
            ..carrier_grant(Constraint::OutputDigestSha256("aa".repeat(32)))
        };
        assert!(super::helpers::grant_binds_event(&unconstrained, &event));
    }
}
