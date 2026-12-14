use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use chio_core_types::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_secret_broker::daemon_runtime::BrokerDaemonMigrationConfig;
use chio_secret_broker::migration::production_broker_migration_posture_digest;
use chio_security_types::ports::{Digest32, RecordId};
use chio_security_types::{
    EnterpriseMigrationControl, EnterpriseMigrationKey, EnterpriseMigrationScopeKind,
    EnterpriseMigrationStateStore, EnterpriseMigrationTransitionBody,
};
use chio_store_sqlite::{
    sign_enterprise_migration_transition, SqliteEnterpriseMigrationOpenPolicy,
    SqliteEnterpriseMigrationStateStore,
};
use chio_test_support::prelude::*;

pub fn private_tempdir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().test_expect("tempdir");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
        .test_expect("harden database directory");
    directory
}

pub fn enforced_broker_migration(
    directory: &Path,
    deployment_id: &str,
    credential_provider: &str,
) -> BrokerDaemonMigrationConfig {
    let directory = fs::canonicalize(directory).test_expect("canonical migration directory");
    let state_database_path = directory.join("enterprise-migration.sqlite3");
    let key = Keypair::from_seed(&[159; 32]);
    let pin = key.public_key();
    let enrolled = DisjointRoleKeys::from_pins([(AuthorityRole::OperatorConfig, pin.clone())])
        .test_expect("enroll broker migration operator");
    let signer = RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(key));
    let policy = SqliteEnterpriseMigrationOpenPolicy::new(vec![pin.clone()], Vec::new(), &enrolled)
        .test_expect("migration open policy");
    let store = SqliteEnterpriseMigrationStateStore::open(&state_database_path, policy.clone())
        .test_expect("open migration ledger");
    let deployment_id = RecordId::new(deployment_id).test_expect("migration deployment identifier");
    let credential_provider =
        RecordId::new(credential_provider).test_expect("migration provider identifier");
    let mut heads = Vec::new();
    for (control, seed) in [
        (EnterpriseMigrationControl::BrokerCredentialCustody, 0x41_u8),
        (EnterpriseMigrationControl::BrokerQuotaEnforcement, 0x51_u8),
    ] {
        let key = EnterpriseMigrationKey {
            deployment_id: deployment_id.clone(),
            scope_kind: EnterpriseMigrationScopeKind::Provider,
            scope_id: credential_provider.clone(),
            control,
        };
        let registration = EnterpriseMigrationTransitionBody::enforced(
            key.clone(),
            production_broker_migration_posture_digest(
                &deployment_id,
                &credential_provider,
                control,
            )
            .test_expect("enforced migration posture"),
            Digest32::new([seed; 32]),
            Digest32::new([seed.saturating_add(1); 32]),
            Digest32::new([seed.saturating_add(2); 32]),
            1,
            pin.to_text(),
        )
        .test_expect("migration registration");
        let registration = sign_enterprise_migration_transition(registration, &signer, &policy)
            .test_expect("sign migration registration");
        let _ = store
            .register(&registration)
            .test_expect("register migration registration");
        let state = store
            .load(&key)
            .test_expect("load migration registration")
            .test_expect("migration registration exists");
        heads.push(state.head());
    }
    heads.sort_unstable();
    drop(store);
    fs::set_permissions(&state_database_path, fs::Permissions::from_mode(0o600))
        .test_expect("harden migration ledger");
    BrokerDaemonMigrationConfig {
        state_database_path,
        deployment_id,
        credential_provider,
        trusted_transition_signers: vec![pin],
        heads,
    }
}
