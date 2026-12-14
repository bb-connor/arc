use std::error::Error;
use std::sync::{Arc, Barrier};
use std::thread;

use chio_core::{
    canonical_json_bytes, sign_wrapped, AuthorityRole, DisjointRoleKeys, Keypair, PublicKey,
    RoleSigner, Signature, PUBLIC_KEY_TEXT_LEN, SIGNATURE_TEXT_LEN,
};
use chio_security_types::ports::{Digest32, PortErrorKind, RecordId};
use chio_security_types::{
    EnterpriseMigrationControl, EnterpriseMigrationHead, EnterpriseMigrationKey,
    EnterpriseMigrationRegisterOutcome, EnterpriseMigrationRuntimeBinding,
    EnterpriseMigrationRuntimeError, EnterpriseMigrationScopeKind, EnterpriseMigrationState,
    EnterpriseMigrationStateStore, EnterpriseMigrationTransition,
    EnterpriseMigrationTransitionBody, ENTERPRISE_MIGRATION_TRANSITION_SIGNATURE_DOMAIN,
};
use chio_store_sqlite::{
    enterprise_migration_transition_digest, sign_enterprise_migration_transition,
    SqliteEnterpriseMigrationOpenPolicy, SqliteEnterpriseMigrationStateStore,
    SqliteEnterpriseMigrationStateStoreError,
};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

type TestResult = Result<(), Box<dyn Error>>;

fn test_path(
    directory: &tempfile::TempDir,
    file_name: &str,
) -> Result<std::path::PathBuf, std::io::Error> {
    Ok(std::fs::canonicalize(directory.path())?.join(file_name))
}

fn migration_key() -> Result<EnterpriseMigrationKey, Box<dyn Error>> {
    Ok(EnterpriseMigrationKey {
        deployment_id: RecordId::new("production.us-east-1")?,
        scope_kind: EnterpriseMigrationScopeKind::Provider,
        scope_id: RecordId::new("provider.payments")?,
        control: EnterpriseMigrationControl::BrokerCredentialCustody,
    })
}

const fn digest(byte: u8) -> Digest32 {
    Digest32::new([byte; 32])
}

// Establish the ledger's pin before constructing any transition. No record
// supplies a verification key or changes the operator's enrollment.
struct LedgerSigner {
    operator: RoleSigner,
    pinned: PublicKey,
    enrolled: DisjointRoleKeys,
}

fn ledger_signer(seed: u8) -> chio_core::Result<LedgerSigner> {
    let key = Keypair::from_seed(&[seed; 32]);
    let pinned = key.public_key();
    let enrolled = DisjointRoleKeys::from_pins([(AuthorityRole::OperatorConfig, pinned.clone())])?;
    Ok(LedgerSigner {
        operator: RoleSigner::new(AuthorityRole::OperatorConfig, Arc::new(key)),
        pinned,
        enrolled,
    })
}

fn policy(
    signer: &LedgerSigner,
    heads: Vec<EnterpriseMigrationHead>,
) -> Result<SqliteEnterpriseMigrationOpenPolicy, SqliteEnterpriseMigrationStateStoreError> {
    SqliteEnterpriseMigrationOpenPolicy::new(vec![signer.pinned.clone()], heads, &signer.enrolled)
}

fn registration(
    key: EnterpriseMigrationKey,
    signer: &LedgerSigner,
    seed: u8,
) -> Result<EnterpriseMigrationTransition, Box<dyn Error>> {
    let body = EnterpriseMigrationTransitionBody::enforced(
        key,
        digest(seed),
        digest(seed.wrapping_add(1)),
        digest(seed.wrapping_add(2)),
        digest(seed.wrapping_add(3)),
        100,
        signer.pinned.to_text(),
    )?;
    Ok(sign_enterprise_migration_transition(
        body,
        &signer.operator,
        &policy(signer, Vec::new())?,
    )?)
}

fn register(
    store: &SqliteEnterpriseMigrationStateStore,
    transition: &EnterpriseMigrationTransition,
) -> Result<EnterpriseMigrationState, Box<dyn Error>> {
    match store.register(transition)? {
        EnterpriseMigrationRegisterOutcome::Registered(state) => Ok(state),
        EnterpriseMigrationRegisterOutcome::Existing(_)
        | EnterpriseMigrationRegisterOutcome::Conflict(_) => {
            Err("first registration did not append the enforced registration".into())
        }
    }
}

fn insert_raw_row(
    connection: &Connection,
    transition: &EnterpriseMigrationTransition,
    transition_digest: Digest32,
) -> rusqlite::Result<usize> {
    let body = &transition.body;
    let trusted_at_unix_ms = i64::try_from(body.trusted_at_unix_ms)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    connection.execute(
        r#"
        INSERT INTO enterprise_migration_transitions (
            deployment_id, scope_kind, scope_id, control, signature_domain,
            schema_version, posture_digest, evidence_digest, authorization_digest,
            intent_digest, trusted_at_unix_ms, signer_public_key, signature,
            transition_digest
        ) VALUES (?1, 'provider', ?2, 'broker_credential_custody', ?3,
                  1, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
        "#,
        params![
            body.key.deployment_id.as_str(),
            body.key.scope_id.as_str(),
            body.signature_domain,
            body.posture_digest.as_bytes().as_slice(),
            body.evidence_digest.as_bytes().as_slice(),
            body.authorization_digest.as_bytes().as_slice(),
            body.intent_digest.as_bytes().as_slice(),
            trusted_at_unix_ms,
            body.signer_public_key,
            transition.signature,
            transition_digest.as_bytes().as_slice(),
        ],
    )
}

#[test]
fn enforced_registration_survives_reopen_under_its_head() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = test_path(&directory, "enterprise-migration.sqlite3")?;
    let key = migration_key()?;
    let signer = ledger_signer(0x51)?;
    let store = SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, Vec::new())?)?;

    let transition = registration(key.clone(), &signer, 1)?;
    let enforced = register(&store, &transition)?;
    assert_eq!(
        enforced.transition_digest,
        enterprise_migration_transition_digest(&transition, &policy(&signer, Vec::new())?)?
    );
    drop(store);

    let reopened =
        SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, vec![enforced.head()])?)?;
    let persisted = reopened
        .load(&key)?
        .ok_or("registered migration state was absent after reopen")?;
    assert_eq!(persisted, enforced);
    Ok(())
}

#[test]
fn enterprise_migration_transition_digest_is_the_body_digest() -> TestResult {
    let signer = ledger_signer(0x51)?;
    let ledger = policy(&signer, Vec::new())?;
    let key = migration_key()?;
    let first = registration(key.clone(), &signer, 1)?;
    let second =
        sign_enterprise_migration_transition(first.body.clone(), &signer.operator, &ledger)?;
    assert_ne!(
        first.signature, second.signature,
        "expected two hedged signings"
    );

    // Construct the signed body independently of the local pk1. storage record.
    assert_eq!(
        ENTERPRISE_MIGRATION_TRANSITION_SIGNATURE_DOMAIN,
        "chio.enterprise-migration-transition.v1"
    );
    let unsigned = serde_json::json!({
        "signature_domain": ENTERPRISE_MIGRATION_TRANSITION_SIGNATURE_DOMAIN,
        "schema_version": 1,
        "key": key,
        "posture_digest": digest(1),
        "evidence_digest": digest(2),
        "authorization_digest": digest(3),
        "intent_digest": digest(4),
        "trusted_at_unix_ms": 100,
        "signer": signer.pinned.id()
    });
    let expected = Digest32::new(
        Sha256::new()
            .chain_update(b"chio.enterprise-migration.transition.body-digest.v1\0")
            .chain_update(canonical_json_bytes(&unsigned)?)
            .finalize()
            .into(),
    );
    for signed in [&first, &second] {
        signer.enrolled.verify_single_role(
            AuthorityRole::OperatorConfig,
            &signer.pinned,
            ENTERPRISE_MIGRATION_TRANSITION_SIGNATURE_DOMAIN,
            &unsigned,
            &Signature::from_text(&signed.signature)?,
        )?;
        assert_eq!(
            enterprise_migration_transition_digest(signed, &ledger)?,
            expected
        );
    }

    let directory = tempfile::tempdir()?;
    let path = test_path(&directory, "enterprise-migration.sqlite3")?;
    let store = SqliteEnterpriseMigrationStateStore::open(&path, ledger)?;
    let registered = register(&store, &first)?;
    assert_eq!(registered.transition_digest, expected);
    assert!(matches!(
        store.register(&second)?,
        EnterpriseMigrationRegisterOutcome::Existing(state) if state == registered
    ));
    // A known body digest cannot authorize an unverified retry.
    let mut forged = second;
    forged.signature = registration(key.clone(), &signer, 5)?.signature;
    let error = store
        .register(&forged)
        .err()
        .ok_or("invalid retry accepted")?;
    assert_eq!(error.kind(), PortErrorKind::InvalidData);
    drop(store);
    let reopened = SqliteEnterpriseMigrationStateStore::open(
        &path,
        policy(&signer, vec![registered.head()])?,
    )?;
    assert_eq!(reopened.load(&key)?, Some(registered));
    let connection = Connection::open(&path)?;
    let signatures = connection
        .prepare("SELECT signature FROM enterprise_migration_transitions")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(signatures, [first.signature]);
    Ok(())
}

#[test]
fn migration_transition_key_is_refused_for_key_log_events() -> TestResult {
    let signer = ledger_signer(0x51)?;
    let ledger = policy(&signer, Vec::new())?;
    let transition = registration(migration_key()?, &signer, 1)?;
    let signature = Signature::from_text(&transition.signature)?;
    for (role, schema) in [
        (AuthorityRole::KeyLogRecovery, "chio.key-log.event.v1"),
        (AuthorityRole::Capability, "chio.capability.v1"),
        (
            AuthorityRole::AuthorityRecovery,
            "chio.authority-recovery.v1",
        ),
        (AuthorityRole::FlowRecovery, "chio.recovery.grant.v1"),
        (
            AuthorityRole::SemanticRootRecovery,
            "chio.recovery.signed-semantic-package.v1",
        ),
    ] {
        chio_core::ensure_schema_role(schema, role)?;
        assert!(matches!(
            sign_wrapped(&signer.operator, schema, &transition.body),
            Err(chio_core::Error::RoleRefusedSchema {
                role: AuthorityRole::OperatorConfig
            })
        ));
        assert!(matches!(
            signer.enrolled.verify_single_role(
                role,
                &signer.pinned,
                schema,
                &transition.body,
                &signature
            ),
            Err(chio_core::Error::SignerKeyMismatch)
        ));
        // Keep the public identity fixed so an identity mismatch cannot mask
        // either a wrong enrollment role or a wrong signing handle.
        let wrong = DisjointRoleKeys::from_pins([(role, signer.pinned.clone())])?;
        assert!(matches!(
            SqliteEnterpriseMigrationOpenPolicy::new(
                vec![signer.pinned.clone()],
                Vec::new(),
                &wrong
            ),
            Err(SqliteEnterpriseMigrationStateStoreError::InvalidOpenPolicy)
        ));
        let handle = RoleSigner::new(role, Arc::new(Keypair::from_seed(&[0x51; 32])));
        assert!(matches!(
            sign_enterprise_migration_transition(transition.body.clone(), &handle, &ledger),
            Err(SqliteEnterpriseMigrationStateStoreError::Cryptography)
        ));
    }
    Ok(())
}

#[test]
fn enterprise_migration_transition_signed_outside_trusted_signers_is_refused() -> TestResult {
    let trusted = ledger_signer(0x51)?;
    let foreign = ledger_signer(0x72)?;
    assert!(matches!(
        SqliteEnterpriseMigrationOpenPolicy::new(
            vec![foreign.pinned.clone()],
            Vec::new(),
            &trusted.enrolled
        ),
        Err(SqliteEnterpriseMigrationStateStoreError::InvalidOpenPolicy)
    ));
    // Both operators are legitimate in the host policy. Only one is pinned
    // for this ledger, even when a foreign record has a valid signature.
    let operators = DisjointRoleKeys::from_pins([
        (AuthorityRole::OperatorConfig, trusted.pinned.clone()),
        (AuthorityRole::OperatorConfig, foreign.pinned.clone()),
    ])?;
    let ledger = SqliteEnterpriseMigrationOpenPolicy::new(
        vec![trusted.pinned.clone()],
        Vec::new(),
        &operators,
    )?;
    let key = migration_key()?;
    let transition = registration(key.clone(), &foreign, 1)?;
    let valid_digest =
        enterprise_migration_transition_digest(&transition, &policy(&foreign, Vec::new())?)?;
    assert!(matches!(
        sign_enterprise_migration_transition(transition.body.clone(), &foreign.operator, &ledger),
        Err(SqliteEnterpriseMigrationStateStoreError::Cryptography)
    ));
    assert!(matches!(
        enterprise_migration_transition_digest(&transition, &ledger),
        Err(SqliteEnterpriseMigrationStateStoreError::Cryptography)
    ));
    let directory = tempfile::tempdir()?;
    let path = test_path(&directory, "enterprise-migration.sqlite3")?;
    let store = SqliteEnterpriseMigrationStateStore::open(&path, ledger)?;
    let error = store
        .register(&transition)
        .err()
        .ok_or("foreign signer accepted")?;
    assert_eq!(error.kind(), PortErrorKind::InvalidData);
    assert!(store.load(&key)?.is_none());
    let connection = Connection::open(&path)?;
    assert_eq!(insert_raw_row(&connection, &transition, valid_digest)?, 1);
    let error = store.load(&key).err().ok_or("foreign row accepted")?;
    assert_eq!(error.kind(), PortErrorKind::IntegrityFailure);
    Ok(())
}

#[test]
fn migration_ledger_requires_canonical_key_and_signature_text() -> TestResult {
    let signer = ledger_signer(0x51)?;
    let ledger = policy(&signer, Vec::new())?;
    let transition = registration(migration_key()?, &signer, 1)?;
    let key = &transition.body.signer_public_key;
    let sig = &transition.signature;
    assert_eq!(key.len(), PUBLIC_KEY_TEXT_LEN);
    assert_eq!(sig.len(), SIGNATURE_TEXT_LEN);
    assert_eq!(
        PublicKey::from_text(key)?.as_bytes(),
        signer.pinned.as_bytes()
    );
    assert_eq!(Signature::from_text(sig)?.to_text(), *sig);
    let refuse = |bad: &EnterpriseMigrationTransition| {
        assert!(matches!(
            enterprise_migration_transition_digest(bad, &ledger),
            Err(SqliteEnterpriseMigrationStateStoreError::Cryptography)
        ));
    };
    for replacement in [
        hex::encode(signer.pinned.as_bytes()),
        key.replacen("pk1.", "PK1.", 1),
        format!("{key}="),
    ] {
        let mut bad = transition.clone();
        bad.body.signer_public_key = replacement;
        assert!(bad.validate_shape().is_err());
        refuse(&bad);
    }
    for replacement in [
        hex::encode(Signature::from_text(sig)?.as_bytes()),
        sig.replacen("sig1.", "SIG1.", 1),
        format!("{sig}="),
    ] {
        let mut bad = transition.clone();
        bad.signature = replacement;
        assert!(bad.validate_shape().is_err());
        refuse(&bad);
    }
    // The transport accepts labeled base64url text. The ledger must additionally
    // reject short values and alternate encodings of the same signature bytes.
    let mut short_key = transition.clone();
    short_key.body.signer_public_key = "pk1.A".into();
    let mut short_sig = transition.clone();
    short_sig.signature = "sig1.A".into();
    let mut alias = transition.clone();
    let last = match alias.signature.pop() {
        Some('A') => 'B',
        Some('Q') => 'R',
        Some('g') => 'h',
        Some('w') => 'x',
        _ => return Err("noncanonical signature tail from signer".into()),
    };
    alias.signature.push(last);
    for malformed in [short_key, short_sig, alias] {
        malformed.validate_shape()?;
        refuse(&malformed);
    }
    Ok(())
}

#[test]
fn runtime_binding_rejects_posture_rebinding_and_state_replacement() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = test_path(&directory, "enterprise-migration.sqlite3")?;
    let signer = ledger_signer(0x51)?;
    let key = migration_key()?;
    let store: Arc<dyn EnterpriseMigrationStateStore> = Arc::new(
        SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, Vec::new())?)?,
    );
    let transition = registration(key.clone(), &signer, 1)?;
    store.register(&transition)?;

    assert_eq!(
        EnterpriseMigrationRuntimeBinding::load(&store, &key, digest(99))
            .err()
            .ok_or("a different posture bound")?,
        EnterpriseMigrationRuntimeError::PostureMismatch
    );
    let binding = EnterpriseMigrationRuntimeBinding::load(&store, &key, digest(1))?;
    binding.revalidate()?;

    let other_key = EnterpriseMigrationKey {
        scope_id: RecordId::new("provider.other")?,
        ..key
    };
    assert_eq!(
        EnterpriseMigrationRuntimeBinding::load(&store, &other_key, digest(1))
            .err()
            .ok_or("an unregistered key bound")?,
        EnterpriseMigrationRuntimeError::Unregistered
    );
    Ok(())
}

#[test]
fn duplicate_registration_is_classified_without_replace() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = test_path(&directory, "enterprise-migration.sqlite3")?;
    let signer = ledger_signer(0x51)?;
    let key = migration_key()?;
    let store = SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, Vec::new())?)?;
    let first = registration(key.clone(), &signer, 1)?;
    let enforced = register(&store, &first)?;

    assert!(matches!(
        store.register(&first)?,
        EnterpriseMigrationRegisterOutcome::Existing(_)
    ));
    let conflicting = registration(key, &signer, 40)?;
    assert!(matches!(
        store.register(&conflicting)?,
        EnterpriseMigrationRegisterOutcome::Conflict(_)
    ));
    assert_eq!(
        store
            .load(&enforced.key)?
            .ok_or("registration disappeared")?,
        enforced
    );
    Ok(())
}

#[test]
fn valid_signature_from_untrusted_signer_is_rejected() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = test_path(&directory, "enterprise-migration.sqlite3")?;
    let trusted = ledger_signer(0x51)?;
    let untrusted = ledger_signer(0x72)?;
    let store = SqliteEnterpriseMigrationStateStore::open(&path, policy(&trusted, Vec::new())?)?;
    let transition = registration(migration_key()?, &untrusted, 1)?;
    let error = store
        .register(&transition)
        .err()
        .ok_or("untrusted transition signer was accepted")?;
    assert_eq!(error.kind(), PortErrorKind::InvalidData);
    Ok(())
}

#[test]
fn two_connections_race_one_registration_and_one_conflict() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = test_path(&directory, "enterprise-migration.sqlite3")?;
    let signer = ledger_signer(0x51)?;
    let key = migration_key()?;
    let first = SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, Vec::new())?)?;
    let second = SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, Vec::new())?)?;
    let left_transition = registration(key.clone(), &signer, 10)?;
    let right_transition = registration(key, &signer, 30)?;
    let barrier = Arc::new(Barrier::new(2));
    let left_barrier = Arc::clone(&barrier);
    let right_barrier = Arc::clone(&barrier);

    let left = thread::spawn(move || {
        left_barrier.wait();
        first.register(&left_transition)
    });
    let right = thread::spawn(move || {
        right_barrier.wait();
        second.register(&right_transition)
    });
    let left = left
        .join()
        .map_err(|_| "left race participant panicked")??;
    let right = right
        .join()
        .map_err(|_| "right race participant panicked")??;
    let registered = [&left, &right]
        .iter()
        .filter(|outcome| matches!(outcome, EnterpriseMigrationRegisterOutcome::Registered(_)))
        .count();
    let conflicts = [&left, &right]
        .iter()
        .filter(|outcome| matches!(outcome, EnterpriseMigrationRegisterOutcome::Conflict(_)))
        .count();
    assert_eq!((registered, conflicts), (1, 1));
    Ok(())
}

#[test]
fn raw_sql_cannot_update_delete_or_add_a_second_registration() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = test_path(&directory, "enterprise-migration.sqlite3")?;
    let signer = ledger_signer(0x51)?;
    let key = migration_key()?;
    let store = SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, Vec::new())?)?;
    let enforced = register(&store, &registration(key.clone(), &signer, 1)?)?;

    let connection = Connection::open(&path)?;
    assert!(connection
        .execute(
            "UPDATE enterprise_migration_transitions SET posture_digest = ?1",
            params![digest(90).as_bytes().as_slice()],
        )
        .is_err());
    assert!(connection
        .execute("DELETE FROM enterprise_migration_transitions", [])
        .is_err());
    let competing = registration(key.clone(), &signer, 50)?;
    let other_digest =
        enterprise_migration_transition_digest(&competing, &policy(&signer, Vec::new())?)?;
    assert!(insert_raw_row(&connection, &competing, other_digest).is_err());

    assert_eq!(
        store.load(&key)?.ok_or("registration disappeared")?,
        enforced
    );
    Ok(())
}

#[test]
fn load_rejects_raw_row_with_invalid_signature() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = test_path(&directory, "enterprise-migration.sqlite3")?;
    let signer = ledger_signer(0x51)?;
    let key = migration_key()?;
    let store = SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, Vec::new())?)?;

    let connection = Connection::open(&path)?;
    // Keep the correct authenticated body digest and a well-formed signature,
    // but transplant that signature from another body under the same key.
    let mut row = registration(key.clone(), &signer, 60)?;
    let expected = enterprise_migration_transition_digest(&row, &policy(&signer, Vec::new())?)?;
    row.signature = registration(key.clone(), &signer, 61)?.signature;
    row.validate_shape()?;
    assert_eq!(insert_raw_row(&connection, &row, expected)?, 1);
    let error = store
        .load(&key)
        .err()
        .ok_or("invalid raw signature unexpectedly verified")?;
    assert_eq!(error.kind(), PortErrorKind::IntegrityFailure);
    drop(connection);
    drop(store);
    let head = EnterpriseMigrationHead {
        key,
        transition_digest: expected,
    };
    assert!(matches!(
        SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, vec![head])?),
        Err(SqliteEnterpriseMigrationStateStoreError::Integrity)
    ));
    Ok(())
}

#[test]
fn independently_anchored_head_rejects_another_valid_registration() -> TestResult {
    let directory = tempfile::tempdir()?;
    let restored_path = test_path(&directory, "restored.sqlite3")?;
    let current_path = test_path(&directory, "current.sqlite3")?;
    let signer = ledger_signer(0x51)?;
    let key = migration_key()?;

    let restored =
        SqliteEnterpriseMigrationStateStore::open(&restored_path, policy(&signer, Vec::new())?)?;
    register(&restored, &registration(key.clone(), &signer, 1)?)?;
    drop(restored);

    let current =
        SqliteEnterpriseMigrationStateStore::open(&current_path, policy(&signer, Vec::new())?)?;
    let enforced = register(&current, &registration(key, &signer, 10)?)?;
    drop(current);

    let reopened = SqliteEnterpriseMigrationStateStore::open(
        &restored_path,
        policy(&signer, vec![enforced.head()])?,
    );
    assert!(matches!(
        reopened,
        Err(SqliteEnterpriseMigrationStateStoreError::Integrity)
    ));
    Ok(())
}

#[test]
fn staged_transition_table_is_rejected() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = test_path(&directory, "enterprise-migration.sqlite3")?;
    let connection = Connection::open(&path)?;
    connection.execute_batch(
        "CREATE TABLE enterprise_migration_transitions (\
             deployment_id TEXT NOT NULL, generation INTEGER NOT NULL, \
             to_stage INTEGER NOT NULL, PRIMARY KEY (deployment_id, generation)) STRICT",
    )?;
    drop(connection);

    let signer = ledger_signer(0x51)?;
    assert!(matches!(
        SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, Vec::new())?),
        Err(SqliteEnterpriseMigrationStateStoreError::Integrity)
    ));
    Ok(())
}

#[test]
fn schema_trigger_removal_is_detected_before_load() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = test_path(&directory, "enterprise-migration.sqlite3")?;
    let signer = ledger_signer(0x51)?;
    let key = migration_key()?;
    let store = SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, Vec::new())?)?;
    register(&store, &registration(key.clone(), &signer, 1)?)?;

    let connection = Connection::open(&path)?;
    connection.execute_batch("DROP TRIGGER enterprise_migration_transitions_no_delete")?;
    let error = store
        .load(&key)
        .err()
        .ok_or("load ignored a removed authority trigger")?;
    assert_eq!(error.kind(), PortErrorKind::IntegrityFailure);
    drop(store);
    drop(connection);
    assert!(matches!(
        SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, Vec::new())?),
        Err(SqliteEnterpriseMigrationStateStoreError::Integrity)
    ));
    Ok(())
}

#[test]
fn retired_mutable_row_table_is_rejected() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = test_path(&directory, "enterprise-migration.sqlite3")?;
    let connection = Connection::open(&path)?;
    connection.execute_batch(
        "CREATE TABLE enterprise_migration_state (deployment_id TEXT PRIMARY KEY)",
    )?;
    drop(connection);

    let signer = ledger_signer(0x51)?;
    assert!(matches!(
        SqliteEnterpriseMigrationStateStore::open(&path, policy(&signer, Vec::new())?),
        Err(SqliteEnterpriseMigrationStateStoreError::Integrity)
    ));
    Ok(())
}

#[test]
fn volatile_and_relative_paths_are_rejected() -> TestResult {
    let signer = ledger_signer(0x51)?;
    assert!(matches!(
        SqliteEnterpriseMigrationOpenPolicy::new(Vec::new(), Vec::new(), &signer.enrolled),
        Err(SqliteEnterpriseMigrationStateStoreError::MissingTrustedSigner)
    ));
    assert!(matches!(
        SqliteEnterpriseMigrationStateStore::open(":memory:", policy(&signer, Vec::new())?),
        Err(SqliteEnterpriseMigrationStateStoreError::VolatilePath)
    ));
    assert!(matches!(
        SqliteEnterpriseMigrationStateStore::open(
            "file:enterprise-migration.sqlite3?mode=memory",
            policy(&signer, Vec::new())?
        ),
        Err(SqliteEnterpriseMigrationStateStoreError::VolatilePath)
    ));
    assert!(matches!(
        SqliteEnterpriseMigrationStateStore::open(
            "enterprise-migration.sqlite3",
            policy(&signer, Vec::new())?
        ),
        Err(SqliteEnterpriseMigrationStateStoreError::VolatilePath)
    ));

    let directory = tempfile::tempdir()?;
    let missing_path = test_path(&directory, "missing-anchored.sqlite3")?;
    let missing_anchor = EnterpriseMigrationHead {
        key: migration_key()?,
        transition_digest: digest(99),
    };
    assert!(matches!(
        SqliteEnterpriseMigrationStateStore::open(
            &missing_path,
            policy(&signer, vec![missing_anchor])?
        ),
        Err(SqliteEnterpriseMigrationStateStoreError::Integrity)
    ));
    assert!(!missing_path.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlink_hardlink_and_live_path_replacement_are_rejected() -> TestResult {
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir()?;
    let signer = ledger_signer(0x51)?;
    let base = std::fs::canonicalize(directory.path())?;
    let real_directory = base.join("real");
    std::fs::create_dir(&real_directory)?;
    let linked_directory = base.join("linked");
    symlink(&real_directory, &linked_directory)?;
    assert!(matches!(
        SqliteEnterpriseMigrationStateStore::open(
            linked_directory.join("migration.sqlite3"),
            policy(&signer, Vec::new())?
        ),
        Err(SqliteEnterpriseMigrationStateStoreError::UnsafePath)
    ));

    let hardlink_path = base.join("hardlink.sqlite3");
    let store =
        SqliteEnterpriseMigrationStateStore::open(&hardlink_path, policy(&signer, Vec::new())?)?;
    drop(store);
    std::fs::hard_link(&hardlink_path, base.join("second-link.sqlite3"))?;
    assert!(matches!(
        SqliteEnterpriseMigrationStateStore::open(&hardlink_path, policy(&signer, Vec::new())?),
        Err(SqliteEnterpriseMigrationStateStoreError::HardLinkedPath)
    ));

    let live_path = base.join("live.sqlite3");
    let live = SqliteEnterpriseMigrationStateStore::open(&live_path, policy(&signer, Vec::new())?)?;
    let key = migration_key()?;
    register(&live, &registration(key.clone(), &signer, 1)?)?;
    std::fs::rename(&live_path, base.join("displaced.sqlite3"))?;
    std::fs::copy(&hardlink_path, &live_path)?;
    let error = live
        .load(&key)
        .err()
        .ok_or("live store ignored replacement of its database path")?;
    assert_eq!(error.kind(), PortErrorKind::IntegrityFailure);
    Ok(())
}
