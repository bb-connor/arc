use chio_test_support::prelude::*;

use std::io::{BufReader, Cursor};

use std::sync::Arc;

use chio_core_types::{sign_wrapped, AuthorityRole, Keypair, RoleSigner, Signer};
use chio_keyring::{
    load_auditor_seed_signer, load_key_log_policy, load_witness_seed_signer,
    read_bounded_json_line, KeyringError, KEY_LOG_AUDIT_READINESS_SCHEMA,
    KEY_LOG_POLICY_DOCUMENT_SCHEMA, KEY_LOG_WITNESS_READINESS_SCHEMA, MAX_CANONICAL_RECORD_BYTES,
};

mod support;

use support::{
    cold_root, keypair, private_tempdir, trusted_temp_path, write_private_file, LOG_ROLE,
};

fn backend(seed: u8) -> Arc<Keypair> {
    keypair(seed)
}

#[test]
fn policy_file_loader_is_strict_and_binds_all_configured_roots() {
    let directory = private_tempdir().test_unwrap();
    let path = trusted_temp_path(&directory, "policy.json");
    let bootstrap = backend(1);
    let operator = backend(2);
    let witness_a = backend(3);
    let witness_b = backend(4);
    let witness_c = backend(5);
    let artifact_time = backend(6);
    let auditor_a = backend(7);
    let auditor_b = backend(8);
    let document = serde_json::json!({
        "schema": KEY_LOG_POLICY_DOCUMENT_SCHEMA,
        "role": "receipt",
        "cold_root_public_key": cold_root().to_text(),
        "log_id": "log.service.test",
        "authority_id": "authority.service.test",
        "bootstrap_public_key": bootstrap.public_key().to_text(),
        "operator_public_key": operator.public_key().to_text(),
        "witness_roster_id": "roster.service.v1",
        "witness_public_keys": {
            "witness.a": witness_a.public_key().to_text(),
            "witness.b": witness_b.public_key().to_text(),
            "witness.c": witness_c.public_key().to_text()
        },
        "recovery_policy_id": "recovery.service.v1",
        "recovery_public_keys": {},
        "recovery_threshold": 0,
        "artifact_time_public_keys": {
            "timestamp.service.v1": artifact_time.public_key().to_text()
        },
        "auditor_public_keys": {
            "audit.a": auditor_a.public_key().to_text(),
            "audit.b": auditor_b.public_key().to_text()
        },
        "max_checkpoint_future_skew_millis": 100
    });
    write_private_file(&path, serde_json::to_vec(&document).test_unwrap()).test_unwrap();

    let policy = load_key_log_policy(&path).test_unwrap();
    assert_eq!(policy.log_id().as_str(), "log.service.test");
    assert_eq!(policy.authority_id().as_str(), "authority.service.test");
    assert_eq!(policy.witness_threshold().test_unwrap(), 2);
    assert_eq!(policy.auditor_public_keys().len(), 2);
    assert_eq!(policy.role(), LOG_ROLE);
    assert_eq!(policy.cold_root(), &cold_root());

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).test_unwrap();
        assert!(load_key_log_policy(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).test_unwrap();

        let hardlink = trusted_temp_path(&directory, "policy-hardlink.json");
        std::fs::hard_link(&path, &hardlink).test_unwrap();
        assert!(load_key_log_policy(&path).is_err());
        std::fs::remove_file(&hardlink).test_unwrap();

        let symlink_path = trusted_temp_path(&directory, "policy-symlink.json");
        symlink(&path, &symlink_path).test_unwrap();
        assert!(load_key_log_policy(&symlink_path).is_err());

        let substituted_parent = trusted_temp_path(&directory, "substituted-parent");
        symlink(directory.path(), &substituted_parent).test_unwrap();
        assert!(load_key_log_policy(substituted_parent.join("policy.json")).is_err());
    }

    let mut incomplete_auditors = document.clone();
    incomplete_auditors["auditor_public_keys"]
        .as_object_mut()
        .test_unwrap()
        .remove("audit.b");
    write_private_file(
        &path,
        serde_json::to_vec(&incomplete_auditors).test_unwrap(),
    )
    .test_unwrap();
    assert!(load_key_log_policy(&path).is_err());

    let mut exempt_role = document.clone();
    exempt_role["role"] = serde_json::Value::String("exempt_jws".to_string());
    write_private_file(&path, serde_json::to_vec(&exempt_role).test_unwrap()).test_unwrap();
    assert!(load_key_log_policy(&path).is_err());

    let mut unlabelled_key = document.clone();
    let operator_text = operator.public_key().to_text();
    unlabelled_key["operator_public_key"] =
        serde_json::Value::String(operator_text.trim_start_matches("pk1.").to_string());
    write_private_file(&path, serde_json::to_vec(&unlabelled_key).test_unwrap()).test_unwrap();
    let refused = load_key_log_policy(&path).test_unwrap_err();
    assert!(
        matches!(
            refused,
            chio_keyring::KeyringError::UntrustedInput(
                chio_core_types::canonical::UntrustedJsonError::Decode(_)
            )
        ),
        "{refused:?}"
    );

    let mut unknown_field = document;
    unknown_field["unexpected"] = serde_json::Value::Bool(true);
    write_private_file(&path, serde_json::to_vec(&unknown_field).test_unwrap()).test_unwrap();
    let refused = load_key_log_policy(&path).test_unwrap_err();
    assert!(
        matches!(
            refused,
            chio_keyring::KeyringError::UntrustedInput(
                chio_core_types::canonical::UntrustedJsonError::Decode(_)
            )
        ),
        "{refused:?}"
    );
}

#[test]
fn bounded_json_line_rejects_requests_over_one_megabyte() {
    let mut oversized = vec![b' '; MAX_CANONICAL_RECORD_BYTES + 1];
    oversized.push(b'\n');
    let mut reader = BufReader::new(Cursor::new(oversized));
    assert!(read_bounded_json_line::<_, serde_json::Value>(&mut reader).is_err());

    let mut reader = BufReader::new(Cursor::new(b"{\"ok\":true}\n"));
    assert_eq!(
        read_bounded_json_line::<_, serde_json::Value>(&mut reader).test_unwrap(),
        Some(serde_json::json!({"ok": true}))
    );
}

#[cfg(unix)]
#[test]
fn witness_seed_loader_rejects_links_and_permissive_modes() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let directory = private_tempdir().test_unwrap();
    let seed_path = seed_file(&directory, "witness.seed", AuthorityRole::KeyLogWitness, 9);
    let loaded = load_witness_seed_signer(&seed_path).test_unwrap();
    assert_eq!(loaded.public_key().test_unwrap(), backend(9).public_key());

    std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o640)).test_unwrap();
    assert!(load_witness_seed_signer(&seed_path).is_err());
    std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o600)).test_unwrap();

    let symlink_path = trusted_temp_path(&directory, "witness-link.seed");
    symlink(&seed_path, &symlink_path).test_unwrap();
    assert_refused_with(load_witness_seed_signer(&symlink_path), "regular file");

    let hardlink_path = trusted_temp_path(&directory, "witness-hardlink.seed");
    std::fs::hard_link(&seed_path, &hardlink_path).test_unwrap();
    assert_refused_with(load_witness_seed_signer(&seed_path), "one hard link");
}

/// Writes an owner-only, role-bound seed for the deterministic test key.
#[cfg(unix)]
fn seed_file(
    directory: &tempfile::TempDir,
    name: &str,
    role: AuthorityRole,
    seed: u8,
) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let seed_path = trusted_temp_path(directory, name);
    let digits = format!("{seed:02x}").repeat(chio_core_types::crypto::SEED_LEN);
    let line = format!("chio-seed.v1 {} {digits}\n", role.as_str());
    write_private_file(&seed_path, line).test_unwrap();
    std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o600)).test_unwrap();
    seed_path
}

#[cfg(unix)]
#[test]
fn witness_seed_signer_refuses_the_audit_readiness_schema() {
    let directory = private_tempdir().test_unwrap();
    let seed_path = seed_file(&directory, "service.seed", AuthorityRole::KeyLogWitness, 9);
    let witness = load_witness_seed_signer(&seed_path).test_unwrap();
    assert_eq!(witness.role(), AuthorityRole::KeyLogWitness);
    assert_eq!(witness.public_key().test_unwrap(), backend(9).public_key());
    let body = serde_json::json!({ "probe": "witness" });
    assert!(sign_wrapped(&witness, KEY_LOG_WITNESS_READINESS_SCHEMA, &body).is_ok());
    assert!(matches!(
        sign_wrapped(&witness, KEY_LOG_AUDIT_READINESS_SCHEMA, &body),
        Err(chio_core_types::Error::RoleRefusedSchema { .. })
    ));
}

#[cfg(unix)]
#[test]
fn auditor_seed_signer_refuses_the_witness_readiness_schema() {
    use std::os::unix::fs::symlink;

    let directory = private_tempdir().test_unwrap();
    let seed_path = seed_file(&directory, "service.seed", AuthorityRole::KeyLogAuditor, 7);
    let auditor = load_auditor_seed_signer(&seed_path).test_unwrap();
    assert_eq!(auditor.role(), AuthorityRole::KeyLogAuditor);
    assert_eq!(auditor.public_key().test_unwrap(), backend(7).public_key());
    let body = serde_json::json!({ "probe": "auditor" });
    assert!(sign_wrapped(&auditor, KEY_LOG_AUDIT_READINESS_SCHEMA, &body).is_ok());
    assert!(matches!(
        sign_wrapped(&auditor, KEY_LOG_WITNESS_READINESS_SCHEMA, &body),
        Err(chio_core_types::Error::RoleRefusedSchema { .. })
    ));

    // The auditor loader applies the same file checks as the witness one.
    let symlink_path = trusted_temp_path(&directory, "auditor-link.seed");
    symlink(&seed_path, &symlink_path).test_unwrap();
    assert_refused_with(load_auditor_seed_signer(&symlink_path), "regular file");
}

#[cfg(unix)]
fn assert_refused_with(result: chio_keyring::Result<RoleSigner>, expected: &str) {
    match result {
        Err(KeyringError::StateInvariant(message)) => {
            assert!(
                message.contains(expected),
                "expected a refusal naming `{expected}`, got `{message}`"
            );
        }
        Err(other) => panic!("expected a refusal naming `{expected}`, got `{other}`"),
        Ok(_) => panic!("expected a refusal naming `{expected}`, but the seed loaded"),
    }
}

#[cfg(unix)]
#[test]
fn witness_seed_loader_refuses_group_or_other_access_before_reading_content() {
    use std::os::unix::fs::PermissionsExt;

    let directory = private_tempdir().test_unwrap();
    let seed_path = trusted_temp_path(&directory, "witness.seed");
    for (mode, contents) in [
        (0o640, vec![9_u8; 32]),
        (0o604, vec![9_u8; 32]),
        (0o640, vec![9_u8; 64]),
        (0o604, Vec::new()),
    ] {
        write_private_file(&seed_path, &contents).test_unwrap();
        std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(mode)).test_unwrap();
        assert_refused_with(load_witness_seed_signer(&seed_path), "mode 0600");
    }
}

#[cfg(unix)]
#[test]
fn witness_seed_loader_refuses_a_fifo_or_directory_without_blocking() {
    let directory = private_tempdir().test_unwrap();
    let fifo_path = trusted_temp_path(&directory, "witness-fifo.seed");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .test_unwrap();
    assert!(status.success());
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(load_witness_seed_signer(&fifo_path));
    });
    let result = receiver
        .recv_timeout(std::time::Duration::from_secs(10))
        .test_unwrap();
    assert_refused_with(result, "regular file");

    let directory_path = trusted_temp_path(&directory, "witness-directory.seed");
    std::fs::create_dir(&directory_path).test_unwrap();
    assert_refused_with(load_witness_seed_signer(&directory_path), "regular file");
}
