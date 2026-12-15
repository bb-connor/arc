use super::*;
use chio_security_types::{
    ports::{Digest32, RecordId},
    EnterpriseMigrationHead, EnterpriseMigrationKey,
};
use chio_test_support::prelude::*;
use std::collections::BTreeSet;
use std::path::PathBuf;

#[test]
fn paths_are_bounded_before_component_normalization() {
    let longest = format!("/{}", "é".repeat(4095));
    assert!(canonical_path(Path::new(&longest)));
    assert!(!canonical_path(Path::new(&format!("{longest}a"))));
    for rejected in [
        "", "/", "relative", "//path", "/a/", "/a//b", "/./a", "/a/./b", "/../a", "/a/..", "/a\0b",
        "/a\nb", "/a ",
    ] {
        assert!(!canonical_path(Path::new(rejected)), "{rejected:?}");
    }
}

#[test]
fn operator_lists_have_independent_caps() {
    let paths: BTreeSet<PathBuf> = (0..256).map(|i| format!("/r/{i}").into()).collect();
    let mut ceilings = CageOperatorCeilings {
        read_paths: paths.clone(),
        write_paths: paths.clone(),
        forbidden_paths: paths,
        network_destinations: (1..=256)
            .map(|port| chio_manifest::NetworkDestination::new("host.test", port).test_unwrap())
            .collect(),
        environment_variables: (0..256)
            .map(|i| {
                chio_manifest::EnvironmentVariableName::new(format!("FIELD_{i}")).test_unwrap()
            })
            .collect(),
        native_syscall_profiles: BTreeSet::new(),
    };
    validate_ceilings(&ceilings).test_unwrap();
    for field in ["read", "write", "forbidden"] {
        let mut excess = ceilings.clone();
        let paths = match field {
            "read" => &mut excess.read_paths,
            "write" => &mut excess.write_paths,
            _ => &mut excess.forbidden_paths,
        };
        paths.insert("/extra".into());
        assert!(validate_ceilings(&excess).is_err());
    }
    let mut excess = ceilings.clone();
    excess
        .environment_variables
        .insert(chio_manifest::EnvironmentVariableName::new("FIELD_EXTRA").test_unwrap());
    assert!(validate_ceilings(&excess).is_err());
    ceilings
        .network_destinations
        .insert(chio_manifest::NetworkDestination::new("other.test", u16::MAX).test_unwrap());
    assert!(validate_ceilings(&ceilings).is_err());
}

fn runtime() -> CageRuntimePolicy {
    CageRuntimePolicy {
        cage_init_path: "/opt/helper".into(),
        cage_init_binding_digest: "1".repeat(64),
        target_path: "/opt/server".into(),
        target_binding_digest: "a".repeat(64),
        working_directory: "/work".into(),
        runtime_files: BTreeSet::new(),
        target_argv: vec!["/opt/server".into()],
        execution_identity: chio_cage::ExecutionIdentity::new(1, 1, (2..=33).collect())
            .test_unwrap(),
    }
}

#[test]
fn signed_identity_has_a_stricter_group_count_and_revalidates_deserialized_ids() {
    let mut policy = runtime();
    validate_runtime(&policy).test_unwrap();
    policy.execution_identity =
        chio_cage::ExecutionIdentity::new(1, 1, (2..=34).collect()).test_unwrap();
    assert!(validate_runtime(&policy)
        .test_unwrap_err()
        .to_string()
        .contains("execution identity"));
    for identity in [
        serde_json::json!({"uid":0,"gid":1,"supplementary_gids":[]}),
        serde_json::json!({"uid":1,"gid":u32::MAX,"supplementary_gids":[]}),
        serde_json::json!({"uid":1,"gid":1,"supplementary_gids":[1]}),
        serde_json::json!({"uid":1,"gid":1,"supplementary_gids":[3,2]}),
        serde_json::json!({"uid":1,"gid":1,"supplementary_gids":[2,2]}),
    ] {
        policy.execution_identity = serde_json::from_value(identity).test_unwrap();
        assert!(validate_runtime(&policy)
            .test_unwrap_err()
            .to_string()
            .contains("execution identity"));
    }
}

#[test]
fn runtime_file_and_argv_limits_include_platform_and_signed_bounds() {
    let mut policy = runtime();
    policy.runtime_files = (0..48).map(|i| format!("/file/{i}").into()).collect();
    policy.target_argv.resize(256, String::new());
    validate_runtime(&policy).test_unwrap();
    policy.runtime_files.insert("/extra".into());
    assert!(validate_runtime(&policy).is_err());
    policy.runtime_files.clear();
    policy.target_argv.push(String::new());
    assert!(validate_runtime(&policy).is_err());
    policy.target_argv.truncate(1);
    policy.target_argv.push("é".repeat(4096));
    validate_runtime(&policy).test_unwrap();
    policy.target_argv.push("x".repeat(4097));
    assert!(validate_runtime(&policy).is_err());
    policy.target_argv = vec!["/opt/server".into(), "a\0b".into()];
    assert!(validate_runtime(&policy).is_err());
    policy.target_argv = vec!["/different".into()];
    assert!(validate_runtime(&policy).is_err());
    policy.target_argv = vec!["/opt/server".into()];
    policy.target_argv.resize(33, "x".repeat(4096));
    assert!(validate_runtime(&policy).is_err());
}

#[test]
fn both_executable_bindings_require_canonical_sha256() {
    let mut policy = runtime();
    policy.target_binding_digest = "A".repeat(64);
    assert!(validate_runtime(&policy).is_err());
    policy.target_binding_digest = "a".repeat(64);
    policy.cage_init_binding_digest = "1".repeat(63);
    assert!(validate_runtime(&policy).is_err());
}

#[test]
fn limits_cannot_exceed_the_compiled_runtime_contract() {
    let limits = CageLimitPolicy {
        max_artifact_bytes: 268_435_456,
        launch_timeout_ms: 60_000,
        nofile_soft: 192,
        nofile_hard: 192,
    };
    validate_limits(limits).test_unwrap();
    for invalid in [
        CageLimitPolicy {
            max_artifact_bytes: 0,
            ..limits
        },
        CageLimitPolicy {
            max_artifact_bytes: 268_435_457,
            ..limits
        },
        CageLimitPolicy {
            launch_timeout_ms: 0,
            ..limits
        },
        CageLimitPolicy {
            launch_timeout_ms: 60_001,
            ..limits
        },
        CageLimitPolicy {
            nofile_soft: 191,
            ..limits
        },
        CageLimitPolicy {
            nofile_hard: 193,
            ..limits
        },
    ] {
        assert!(validate_limits(invalid).is_err());
    }
}

#[test]
fn receipt_paths_and_identifiers_are_checked_without_opening_files() {
    let mut receipt = CageReceiptRuntimePolicy {
        database_path: "/state/receipts".into(),
        signer_seed_path: "/state/signer".into(),
        rollback_anchor_root: None,
        trusted_signer_public_key: chio_core::PublicKey::from_bytes(
            &[18; chio_core::crypto::PUBLIC_KEY_LEN],
        )
        .test_unwrap()
        .to_text(),
        capability_id: "é".repeat(128),
        tenant_id: Some("t".repeat(256)),
    };
    validate_receipt(&receipt).test_unwrap();
    receipt.tenant_id = Some(String::new());
    assert!(validate_receipt(&receipt).is_err());
    receipt.tenant_id = None;
    receipt.capability_id.push('x');
    assert!(validate_receipt(&receipt).is_err());
    receipt.capability_id = "cap".into();
    receipt.rollback_anchor_root = Some("relative".into());
    assert!(validate_receipt(&receipt).is_err());
    receipt.rollback_anchor_root = Some("/anchor".into());
    validate_receipt(&receipt).test_unwrap();
    receipt.signer_seed_path = receipt.database_path.clone();
    assert!(validate_receipt(&receipt).is_err());
}

#[test]
fn migration_requires_the_exact_deployment_server_control_and_nonzero_digest() {
    let deployment_id = RecordId::new("deployment").test_unwrap();
    let mut migration = CageMigrationPolicy {
        state_database_path: "/state/migration".into(),
        deployment_id: deployment_id.clone(),
        trusted_transition_signers: (1..=16)
            .map(|byte| {
                chio_core::PublicKey::from_bytes(&[byte; chio_core::crypto::PUBLIC_KEY_LEN])
                    .test_unwrap()
            })
            .collect(),
        head: EnterpriseMigrationHead {
            key: EnterpriseMigrationKey {
                deployment_id,
                scope_kind: EnterpriseMigrationScopeKind::ToolServer,
                scope_id: RecordId::new("server").test_unwrap(),
                control: EnterpriseMigrationControl::CageEnforcement,
            },
            transition_digest: Digest32::new([1; 32]),
        },
    };
    migration
        .trusted_transition_signers
        .sort_by_key(chio_core::PublicKey::id);
    validate_migration(&migration, "server").test_unwrap();
    assert!(validate_migration(&migration, "other").is_err());
    let mut changed = migration.clone();
    changed.state_database_path = "relative".into();
    assert!(validate_migration(&changed, "server").is_err());
    let mut changed = migration.clone();
    changed.deployment_id = RecordId::new("other").test_unwrap();
    assert!(validate_migration(&changed, "server").is_err());
    let mut changed = migration.clone();
    changed.head.key.scope_kind = EnterpriseMigrationScopeKind::Provider;
    changed.head.key.control = EnterpriseMigrationControl::BrokerQuotaEnforcement;
    assert!(changed.head.is_valid());
    assert!(validate_migration(&changed, "server").is_err());
    let mut changed = migration.clone();
    changed.head.transition_digest = Digest32::new([0; 32]);
    assert!(validate_migration(&changed, "server").is_err());
    migration.trusted_transition_signers.push(
        chio_core::PublicKey::from_bytes(&[17; chio_core::crypto::PUBLIC_KEY_LEN]).test_unwrap(),
    );
    migration
        .trusted_transition_signers
        .sort_by_key(chio_core::PublicKey::id);
    assert!(validate_migration(&migration, "server").is_err());
    migration.trusted_transition_signers.truncate(1);
    validate_migration(&migration, "server").test_unwrap();
    migration.trusted_transition_signers.clear();
    assert!(validate_migration(&migration, "server").is_err());
}

#[test]
fn broker_requires_one_endpoint_and_a_nonzero_peer_pid() {
    let mut broker = CageBrokerBinding {
        inherited_fd: None,
        socket_path: None,
        authentication_digest: "b".repeat(64),
        expected_peer_identity: chio_cage::BrokerPeerIdentity::new(1, 0, 0),
    };
    assert!(validate_broker(&broker).is_err());
    broker.inherited_fd = Some(2);
    assert!(validate_broker(&broker).is_err());
    broker.inherited_fd = Some(3);
    validate_broker(&broker).test_unwrap();
    broker.socket_path = Some(format!("/x{}", "é".repeat(49)).into());
    assert!(validate_broker(&broker).is_err());
    broker.inherited_fd = None;
    validate_broker(&broker).test_unwrap();
    broker.socket_path = Some(format!("/xx{}", "é".repeat(49)).into());
    assert!(validate_broker(&broker).is_err());
    broker.socket_path = Some("/socket".into());
    broker.expected_peer_identity.pid = 0;
    assert!(validate_broker(&broker).is_err());
    broker.expected_peer_identity.pid = 1;
    broker.authentication_digest = "B".repeat(64);
    assert!(validate_broker(&broker).is_err());
}
