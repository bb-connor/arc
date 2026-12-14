#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::capability::scope::Constraint;

    #[test]
    fn reputation_config_default_is_fail_closed_on_empty_trust_set() {
        let config = ReputationConfig::default();
        assert!(
            !config.has_trusted_kernel_keys(),
            "default should expose the misconfigured state via has_trusted_kernel_keys"
        );
        assert!(
            config.trusted_kernel_keys.is_empty(),
            "default config must leave the trust set explicitly empty so callers cannot \
             accidentally rely on an implicit trust anchor"
        );
    }

    use chio_core::crypto::{DisjointRoleKeys, Keypair, RoleSigner};
    use chio_core::receipt::{body::ChioReceiptBody, decision::ToolCallAction};
    use std::sync::Arc;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;
    const TEST_KERNEL: [u8; 32] = [1; 32];

    fn test_receipt_key() -> PublicKey {
        Keypair::from_seed(&TEST_KERNEL).public_key()
    }

    #[test]
    fn reputation_config_builder_populates_trusted_keys() -> TestResult {
        let a = test_receipt_key();
        let b = Keypair::from_seed(&[2; 32]).public_key();
        let config =
            ReputationConfig::default().with_trusted_kernel_keys([a.clone(), b.clone()])?;
        assert!(config.has_trusted_kernel_keys());
        assert_eq!(config.trusted_kernel_keys.len(), 2);
        assert!(config.trusted_kernel_keys.contains(&a.id()));
        assert!(config.trusted_kernel_keys.contains(&b.id()));
        assert!(config
            .trusted_kernel_keys
            .resolve(AuthorityRole::Capability, &b.id())
            .is_none());
        assert!(!config
            .with_trusted_kernel_keys([])?
            .has_trusted_kernel_keys());
        Ok(())
    }

    #[test]
    fn trusted_kernel_config_round_trips_full_pk1_keys() -> TestResult {
        let key = test_receipt_key();
        let other = Keypair::from_seed(&[2; 32]).public_key();
        let config =
            ReputationConfig::default().with_trusted_kernel_keys([key.clone(), other.clone()])?;
        let wire = serde_json::to_value(&config)?;
        let encoded = wire["trusted_kernel_keys"]
            .as_array()
            .ok_or("expected key array")?;
        assert_eq!(encoded.len(), 2);
        let decoded: ReputationConfig = serde_json::from_str(&serde_json::to_string(&wire)?)?;
        assert_eq!(decoded, config);
        assert_eq!(
            serde_json::from_value::<ReputationConfig>(wire.clone())?,
            config
        );
        for pin in [key, other] {
            assert!(pin.to_text().starts_with("pk1."));
            assert!(encoded.contains(&serde_json::json!(pin.to_text())));
            let resolved = decoded
                .trusted_kernel_keys
                .resolve(AuthorityRole::Receipt, &pin.id())
                .ok_or("missing decoded Receipt key")?;
            assert_eq!(resolved.as_bytes(), pin.as_bytes());
        }
        assert!(receipt_integrity_valid(
            &signed_receipt(AuthorityRole::Receipt)?,
            &decoded
        ));
        Ok(())
    }

    #[test]
    fn duplicate_kernel_keys_reject_the_whole_set() -> TestResult {
        let a = test_receipt_key();
        let b = Keypair::from_seed(&[2; 32]).public_key();
        for pins in [vec![a.clone(), a.clone()], vec![a.clone(), b, a]] {
            let mut wire = serde_json::to_value(ReputationConfig::default())?;
            wire["trusted_kernel_keys"] = serde_json::to_value(&pins)?;
            assert!(ReputationConfig::default()
                .with_trusted_kernel_keys(pins)
                .is_err());
            assert!(serde_json::from_value::<ReputationConfig>(wire).is_err());
        }
        Ok(())
    }

    #[test]
    fn malformed_key_rejects_even_an_otherwise_valid_set() -> TestResult {
        let key = test_receipt_key();
        let valid = key.to_text();
        // A parser that trims whitespace would accept these two distinct keys.
        let second = Keypair::from_seed(&[2; 32]).public_key().to_text();
        let mut malformed = second.clone();
        malformed.replace_range(4..5, "!");
        for invalid in [
            String::new(),
            " ".to_owned(),
            format!(" {second}"),
            format!("{second}\n"),
            "pk1.".to_owned(),
            key.id().to_string(),
            malformed,
        ] {
            let mut wire = serde_json::to_value(ReputationConfig::default())?;
            wire["trusted_kernel_keys"] = serde_json::json!([valid, invalid]);
            assert!(serde_json::from_value::<ReputationConfig>(wire).is_err());
        }
        Ok(())
    }

    fn signed_receipt(role: AuthorityRole) -> chio_core::error::Result<ChioReceipt> {
        let kernel = Keypair::from_seed(&TEST_KERNEL);
        let body = ChioReceiptBody {
            id: "id".to_string(),
            timestamp: 0,
            capability_id: "cap".to_string(),
            tool_server: "srv".to_string(),
            tool_name: "noop".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({}))?,
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            decision: Some(Decision::Allow),
            content_hash: "hash".to_string(),
            policy_hash: "policy".to_string(),
            evidence: vec![],
            metadata: None,
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            signer: kernel.public_key().id(),
            subject: None,
        };
        ChioReceipt::sign(body, &RoleSigner::new(role, Arc::new(kernel)))
    }

    #[test]
    fn capability_key_cannot_stand_in_for_a_receipt_key() {
        assert!(matches!(
            signed_receipt(AuthorityRole::Capability),
            Err(chio_core::Error::RoleRefusedSchema {
                role: AuthorityRole::Capability
            })
        ));
        struct CapabilityOnly(PublicKey);
        impl RoleKeyResolver for CapabilityOnly {
            fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
                (role == AuthorityRole::Capability && self.0.id() == *id).then(|| self.0.clone())
            }
        }
        let receipt = signed_receipt(AuthorityRole::Receipt).unwrap_or_else(|e| panic!("{e}"));
        assert!(!receipt_signed_by_trusted_kernel(
            &receipt,
            &CapabilityOnly(test_receipt_key())
        ));
    }

    #[test]
    fn only_receipt_role_pins_admit_a_signed_receipt() {
        let receipt = signed_receipt(AuthorityRole::Receipt).unwrap_or_else(|e| panic!("{e}"));
        let pin = test_receipt_key();
        for role in AuthorityRole::ALL {
            let keys = DisjointRoleKeys::from_pins([(role, pin.clone())])
                .unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(
                receipt_signed_by_trusted_kernel(&receipt, &keys),
                role == AuthorityRole::Receipt,
                "pin assigned to {role:?}"
            );
        }
    }

    #[test]
    fn receipt_lookup_is_fresh_and_rejects_a_substitute_key() -> TestResult {
        use std::cell::RefCell;

        struct Probe {
            answer: Option<PublicKey>,
            calls: RefCell<Vec<(AuthorityRole, KeyId)>>,
        }
        impl RoleKeyResolver for Probe {
            fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
                self.calls.borrow_mut().push((role, *id));
                self.answer.clone()
            }
        }

        let key = test_receipt_key();
        let other = Keypair::from_seed(&[2; 32]).public_key();
        let receipt = signed_receipt(AuthorityRole::Receipt)?;
        assert_eq!(receipt.signer, key.id());
        assert_eq!(receipt.subject, None);
        assert_ne!(key.id(), other.id());
        let mut probe = Probe {
            answer: None,
            calls: RefCell::new(Vec::new()),
        };
        for (answer, allowed) in [
            (Some(key.clone()), true),
            (Some(other), false),
            (None, false),
            (Some(key.clone()), true),
        ] {
            probe.answer = answer;
            assert_eq!(receipt_signed_by_trusted_kernel(&receipt, &probe), allowed);
            assert_eq!(probe.calls.take(), [(AuthorityRole::Receipt, key.id())]);
        }
        Ok(())
    }

    #[test]
    fn populated_trusted_keys_validate_signed_receipt() -> TestResult {
        let key = test_receipt_key();
        let other = Keypair::from_seed(&[2; 32]).public_key();
        let receipt = signed_receipt(AuthorityRole::Receipt)?;
        let config = ReputationConfig::default().with_trusted_kernel_keys([key, other.clone()])?;
        assert!(receipt_integrity_valid(&receipt, &config));
        let replaced = config.clone().with_trusted_kernel_keys([other.clone()])?;
        assert!(!receipt_integrity_valid(&receipt, &replaced));

        // Both keys are enrolled. Neither the signer nor the receipt id may change.
        let mut changed = receipt.clone();
        changed.signer = other.id();
        assert!(!receipt_integrity_valid(&changed, &config));
        let mut changed = receipt;
        changed.id.push('0');
        assert!(!receipt_integrity_valid(&changed, &config));
        Ok(())
    }

    #[test]
    fn empty_trusted_kernel_set_scores_nothing() {
        reset_empty_trusted_keys_warning_for_tests();
        let receipt = signed_receipt(AuthorityRole::Receipt).unwrap_or_else(|e| panic!("{e}"));
        let config = ReputationConfig::default();
        assert!(!receipt_integrity_valid(&receipt, &config));
        assert!(EMPTY_TRUSTED_KEYS_WARNED.load(Ordering::Acquire));
        assert!(!receipt_integrity_valid(&receipt, &config));
    }

    #[test]
    fn capability_lineage_record_parses_scope_json() {
        let record = CapabilityLineageRecord::from_scope_json(CapabilityLineageScopeJsonInput {
            capability_id: "cap-1".to_string(),
            subject_key: "agent-1".to_string(),
            issuer_key: "issuer-1".to_string(),
            issued_at: 10,
            expires_at: 20,
            scope_json: r#"{"grants":[{"server_id":"srv","tool_name":"read","operations":["invoke"],"constraints":[],"max_invocations":10}],"resource_grants":[],"prompt_grants":[]}"#,
            delegation_depth: 0,
            parent_capability_id: None,
        })
        .unwrap_or_else(|error| panic!("parse capability lineage scope json: {error}"));

        assert_eq!(record.scope.grants.len(), 1);
        assert_eq!(record.scope.grants[0].tool_name, "read");
    }

    #[test]
    fn metric_value_clamps_inputs() {
        assert_eq!(MetricValue::known(-1.0), MetricValue::Known(Ppm::ZERO));
        assert_eq!(MetricValue::known(2.0), MetricValue::Known(Ppm::ONE));
        assert_eq!(MetricValue::known(f64::NAN), MetricValue::Unknown);
        assert_eq!(MetricValue::known(f64::INFINITY), MetricValue::Unknown);
    }

    #[test]
    fn ppm_above_one_million_is_refused() {
        assert_eq!(Ppm::new(1_000_000), Ok(Ppm::ONE));
        assert_eq!(Ppm::new(1_000_001), Err(PpmOutOfRange(1_000_001)));
        assert!(serde_json::from_str::<Ppm>("1000001").is_err());
        assert!(serde_json::from_str::<Ppm>("0.5").is_err());
        assert!(serde_json::from_str::<Ppm>("-1").is_err());
        assert_eq!(
            serde_json::from_str::<Ppm>("500000").ok(),
            Ppm::new(500_000).ok()
        );
    }

    #[test]
    fn metric_value_decodes_only_integer_ppm() {
        let known: MetricValue = serde_json::from_str(r#"{"state":"known","value_ppm":250000}"#)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(known, MetricValue::Known(Ppm(250_000)));
        let float_ppm = r#"{"state":"known","value_ppm":0.25}"#;
        assert!(serde_json::from_str::<MetricValue>(float_ppm).is_err());
        let float_value = r#"{"state":"known","value":0.25}"#;
        assert!(serde_json::from_str::<MetricValue>(float_value).is_err());
    }

    #[test]
    fn ppm_arithmetic_rounds_half_up_and_stays_in_range() {
        assert_eq!(Ppm::ONE.scale(Ppm(250_000)), Ppm(250_000));
        assert_eq!(Ppm(1).scale(Ppm(500_000)), Ppm(1));
        assert_eq!(Ppm(1).scale(Ppm(499_999)), Ppm(0));
        assert_eq!(Ppm(100).saturating_sub(Ppm(200)), Ppm::ZERO);
        assert_eq!(Ppm::from_fraction(0.333_333_5), Some(Ppm(333_334)));
    }

    #[test]
    fn scope_reduction_detects_narrower_constraints() {
        let parent = ChioScope {
            grants: vec![ToolGrant {
                server_id: "srv".to_string(),
                tool_name: "write".to_string(),
                operations: vec![Operation::Invoke, Operation::Delegate],
                constraints: vec![],
                max_invocations: Some(100),
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            resource_grants: vec![],
            prompt_grants: vec![],
        };
        let child = ChioScope {
            grants: vec![ToolGrant {
                server_id: "srv".to_string(),
                tool_name: "write".to_string(),
                operations: vec![Operation::Invoke],
                constraints: vec![Constraint::PathPrefix("/safe".to_string())],
                max_invocations: Some(10),
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            resource_grants: vec![],
            prompt_grants: vec![],
        };

        assert!(scope_reduced(&parent, &child));
        assert!(budget_reduced(&parent, &child));
    }

    #[test]
    fn orphan_child_grant_is_not_counted_as_reduced() {
        let parent = ChioScope {
            grants: vec![
                ToolGrant {
                    server_id: "srv".to_string(),
                    tool_name: "read".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: Some(10),
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                },
                ToolGrant {
                    server_id: "srv".to_string(),
                    tool_name: "write".to_string(),
                    operations: vec![Operation::Invoke],
                    constraints: vec![],
                    max_invocations: Some(10),
                    max_cost_per_invocation: None,
                    max_total_cost: None,
                    dpop_required: None,
                },
            ],
            resource_grants: vec![],
            prompt_grants: vec![],
        };
        let child = ChioScope {
            grants: vec![ToolGrant {
                server_id: "srv".to_string(),
                tool_name: "delete".to_string(),
                operations: vec![Operation::Invoke],
                constraints: vec![Constraint::PathPrefix("/safe".to_string())],
                max_invocations: Some(1),
                max_cost_per_invocation: None,
                max_total_cost: None,
                dpop_required: None,
            }],
            resource_grants: vec![],
            prompt_grants: vec![],
        };

        assert!(!scope_reduced(&parent, &child));
        assert!(!budget_reduced(&parent, &child));
    }

    #[test]
    fn expanded_child_operations_are_not_counted_as_reduced() {
        let parent_grant = ToolGrant {
            server_id: "srv".to_string(),
            tool_name: "write".to_string(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: Some(10),
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        };
        let child_grant = ToolGrant {
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: vec![Constraint::PathPrefix("/safe".to_string())],
            max_invocations: Some(1),
            ..parent_grant.clone()
        };

        assert!(!grant_scope_reduced(&parent_grant, &child_grant));
    }
}
