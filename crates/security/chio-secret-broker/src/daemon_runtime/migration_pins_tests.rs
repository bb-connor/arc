//! Synthetic public bytes only. No daemon, descriptors or ledger are opened.

use super::*;
use chio_core_types::{crypto::PUBLIC_KEY_LEN, RoleKeyResolver};
use chio_security_types::ports::Digest32;
use chio_test_support::prelude::*;

fn pin(byte: u8) -> PublicKey {
    PublicKey::from_bytes(&[byte; PUBLIC_KEY_LEN]).test_expect("synthetic public key")
}

fn config(operators: Vec<PublicKey>) -> BrokerDaemonConfig {
    let deployment_id = RecordId::new("deployment").test_expect("deployment id");
    let credential_provider = RecordId::new("provider").test_expect("provider id");
    let heads = [
        EnterpriseMigrationControl::BrokerCredentialCustody,
        EnterpriseMigrationControl::BrokerQuotaEnforcement,
    ]
    .map(|control| EnterpriseMigrationHead {
        key: EnterpriseMigrationKey {
            deployment_id: deployment_id.clone(),
            scope_kind: EnterpriseMigrationScopeKind::Provider,
            scope_id: credential_provider.clone(),
            control,
        },
        transition_digest: Digest32::new([1; 32]),
    });
    let root = Path::new(if cfg!(windows) {
        "C:/broker"
    } else {
        "/broker"
    });
    BrokerDaemonConfig {
        schema: BROKER_DAEMON_CONFIG_SCHEMA.into(),
        deployment_id: "deployment".into(),
        broker_instance_id: "broker".into(),
        tenant_scope: "tenant".into(),
        audit_runner_id: "runner".into(),
        trusted_audit_runner: pin(50),
        ipc_socket_path: root.join("broker.sock"),
        authority_socket_path: root.join("authority.sock"),
        trusted_capability_issuer: pin(51),
        trusted_authority: pin(52),
        broker_identity: pin(53),
        broker_audience: "broker".into(),
        parent_audience: "parent".into(),
        provider_adapter_id: "adapter".into(),
        provider_adapter_version: 1,
        provider_placement: ProviderPlacementConfig::BearerAuthorization,
        local_adapter: None,
        trusted_service_uid: 1,
        authorized_client_uid: 1,
        ipc_read_timeout_ms: 1000,
        ipc_write_timeout_ms: 1000,
        authority_timeout_ms: 1000,
        maximum_clock_skew_seconds: 30,
        maximum_liveness_snapshot_age_seconds: 30,
        maximum_revocation_snapshot_age_seconds: 30,
        databases: BrokerDaemonDatabaseConfig {
            secret_database_path: root.join("secrets"),
            attempt_database_path: root.join("attempts"),
            admin_replay_database_path: root.join("replay"),
            receipt_database_path: root.join("receipts"),
        },
        enterprise_migration: BrokerDaemonMigrationConfig {
            state_database_path: root.join("migration"),
            deployment_id,
            credential_provider,
            trusted_transition_signers: operators,
            heads: heads.into(),
        },
        admin: BrokerDaemonAdminConfig {
            trusted_approvers: vec![pin(55), pin(56), pin(57)],
            subject: pin(54),
            threshold: 2,
            maximum_token_lifetime_seconds: 60,
        },
        privileged_audit: BrokerDaemonPrivilegedAuditConfig {
            socket_path: root.join("privileged/audit.sock"),
            authorized_runner_uid: 1,
            authorized_runner_gid: 1,
            read_timeout_ms: 1000,
            write_timeout_ms: 1000,
            authorization_lifetime_seconds: 30,
        },
    }
}

#[test]
fn migration_pins_require_one_to_sixteen_strictly_byte_ordered_keys() {
    let left = pin(3);
    let right = pin(208);
    assert!(left.as_bytes() < right.as_bytes());
    assert!(left.to_text() > right.to_text());
    assert!(left.id() > right.id());
    let mut adjacent = *left.as_bytes();
    adjacent[PUBLIC_KEY_LEN - 1] = 4;
    let adjacent = PublicKey::from_bytes(&adjacent).test_expect("different final byte");
    for operators in [
        vec![left.clone()],
        vec![left.clone(), right.clone()],
        vec![left.clone(), adjacent.clone()],
        (0..16).map(pin).collect(),
    ] {
        assert!(config(operators).migration_operator_pins().is_ok());
    }
    for operators in [
        Vec::new(),
        (0..17).map(pin).collect(),
        vec![right, left.clone()],
        vec![adjacent, left.clone()],
        vec![left.clone(), left],
    ] {
        assert!(matches!(
            config(operators).migration_operator_pins(),
            Err(BrokerError::InvalidRequest(message))
                if message == "daemon enterprise migration signers must be bounded, sorted, and unique"
        ));
    }
}

fn other_keys(input: &BrokerDaemonConfig) -> Vec<PublicKey> {
    let mut occupied = vec![
        input.trusted_audit_runner.clone(),
        input.trusted_capability_issuer.clone(),
        input.trusted_authority.clone(),
        input.broker_identity.clone(),
        input.admin.subject.clone(),
    ];
    occupied.extend_from_slice(&input.admin.trusted_approvers);
    occupied
}

#[test]
fn migration_operators_cannot_reuse_any_daemon_or_admin_key() {
    let mut input = config(vec![pin(1)]);
    for other in other_keys(&input) {
        for operators in [vec![pin(1), other.clone()], vec![other, pin(208)]] {
            input.enterprise_migration.trusted_transition_signers = operators;
            assert!(matches!(
                input.migration_operator_pins(),
                Err(BrokerError::InvalidRequest(message))
                    if message == "daemon enterprise migration signers must be independent of other daemon keys"
            ));
        }
    }
}

#[test]
fn migration_enrollment_resolves_only_selected_operator_config_keys() {
    let input = config(vec![pin(3), pin(208)]);
    let enrolled = input
        .migration_operator_pins()
        .test_expect("migration pins");
    let ledger = &input.enterprise_migration;
    for key in &ledger.trusted_transition_signers {
        for role in AuthorityRole::ALL {
            let resolved = enrolled.resolve(role, &key.id());
            if role == AuthorityRole::OperatorConfig {
                let selected = resolved.test_expect("enrolled operator");
                assert_eq!(selected.id(), key.id());
                assert_eq!(selected.as_bytes(), key.as_bytes());
            } else {
                assert!(resolved.is_none());
            }
        }
    }
    let open_policy =
        |keys| SqliteEnterpriseMigrationOpenPolicy::new(keys, ledger.heads.clone(), &enrolled);
    assert!(open_policy(ledger.trusted_transition_signers.clone()).is_ok());
    for other in other_keys(&input).into_iter().chain([pin(2)]) {
        assert!(enrolled
            .resolve(AuthorityRole::OperatorConfig, &other.id())
            .is_none());
        assert!(open_policy(vec![other]).is_err());
    }
}

#[test]
fn migration_pins_require_the_exact_local_deployment_and_control_heads() {
    let valid = config(vec![pin(3)]);
    let mut input = valid.clone();
    input.deployment_id = "different".into();
    assert!(input.migration_operator_pins().is_err());
    let mut input = valid.clone();
    input.enterprise_migration.heads.reverse();
    assert!(input.migration_operator_pins().is_err());
    let mut input = valid.clone();
    input.enterprise_migration.heads[1].transition_digest = Digest32::new([0; 32]);
    assert!(input.migration_operator_pins().is_err());
    let mut input = valid;
    input.enterprise_migration.credential_provider =
        RecordId::new("other").test_expect("other provider");
    assert!(input.migration_operator_pins().is_err());
}
