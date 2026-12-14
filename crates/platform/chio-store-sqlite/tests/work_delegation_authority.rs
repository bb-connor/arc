//! Trusted work-contract roots through the serving authority: every mutation
//! is fenced, command-bound and committed with the global authority chain.

use chio_core::crypto::KeyId;
use chio_core::StoreMutationFence;
use chio_store_sqlite::delegation_store::{SqliteDelegationStore, SqliteDelegationStoreError};
use chio_store_sqlite::{SqliteAuthorityStore, SqliteServingOwnerError};
use chio_workflow::delegation::*;
use std::collections::BTreeSet;
use std::result::Result;
use std::sync::atomic::{AtomicU64, Ordering};

#[path = "work_authority_support/serving.rs"]
mod serving;
use serving::{Fixture, TestResult};

const NOW_MS: u64 = 1_000_000;

fn holder(n: u8) -> KeyId {
    KeyId::from_bytes([n; 32])
}

fn cmd() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!("command-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

fn slot(id: &str, owner: u8, units: u64) -> WorkSlot {
    WorkSlot {
        id: id.into(),
        holder: holder(owner),
        contract: WorkContract {
            effects: BTreeSet::from([Effect {
                server: "research".into(),
                tool: "analyze".into(),
            }]),
            readers: (1..=5).map(|n| holder(n).to_hex()).collect(),
            max_units: units,
            currency: "USD".into(),
            expires_at: 2000,
            depth: 3,
            acceptance: Acceptance {
                clauses: vec![Clause::IntegerRange {
                    pointer: "/count".into(),
                    min: 1,
                    max: 10,
                }],
            },
        },
    }
}

fn assert_open_invalid(fixture: &Fixture, message: &str) {
    let refusal = fixture
        .open()
        .err()
        .map(|error| error.downcast::<SqliteServingOwnerError>());
    assert!(
        matches!(
            &refusal,
            Some(Ok(error)) if matches!(**error, SqliteServingOwnerError::Invalid(ref m) if m == message)
        ),
        "{refusal:?}"
    );
}

fn unknown(result: Result<WorkSlot, SqliteDelegationStoreError>) -> bool {
    matches!(
        result,
        Err(SqliteDelegationStoreError::Rule(DelegationError::Invalid(m))) if m == "unknown work slot"
    )
}

struct Env {
    fixture: Fixture,
    owner: SqliteAuthorityStore,
    store: SqliteDelegationStore,
    fence: StoreMutationFence,
}

impl Env {
    fn new() -> TestResult<Self> {
        let fixture = Fixture::new(NOW_MS)?;
        let env = Self::open(fixture)?;
        env.store
            .create_root(&cmd(), slot("root", 1, 100), &env.fence, NOW_MS)?;
        Ok(env)
    }

    fn open(fixture: Fixture) -> TestResult<Self> {
        let owner = fixture.open()?;
        let store = owner.delegation_store();
        let fence = store.mutation_fence();
        Ok(Self {
            fixture,
            owner,
            store,
            fence,
        })
    }

    fn close(self) -> Fixture {
        let Self {
            fixture,
            owner,
            store,
            ..
        } = self;
        drop(store);
        drop(owner);
        fixture
    }

    fn reopen(self) -> TestResult<Self> {
        Self::open(self.close())
    }

    fn events(&self) -> TestResult<i64> {
        Ok(self.fixture.raw()?.query_row(
            "SELECT count(*) FROM work_delegation_events",
            [],
            |row| row.get(0),
        )?)
    }
}

#[test]
fn root_replay_is_idempotent_and_a_changed_root_conflicts() -> TestResult {
    let env = Env::new()?;
    let events = env.events()?;
    let digest = env.store.allocation_digest("root")?;
    env.store
        .create_root(&cmd(), slot("root", 1, 100), &env.fence, NOW_MS)?;
    assert_eq!(env.events()?, events);
    assert!(matches!(
        env.store
            .create_root(&cmd(), slot("root", 1, 99), &env.fence, NOW_MS),
        Err(SqliteDelegationStoreError::Rule(DelegationError::Conflict))
    ));
    assert_eq!(env.store.slot("root")?, slot("root", 1, 100));
    assert_eq!(env.store.allocation_digest("root")?, digest);
    assert_eq!(env.events()?, events);
    Ok(())
}

#[test]
fn root_holder_must_be_a_reader() -> TestResult {
    let env = Env::new()?;
    let mut outsider = slot("outsider", 9, 10);
    outsider.contract.readers.remove(&holder(9).to_hex());
    assert!(matches!(
        env.store.create_root(&cmd(), outsider, &env.fence, NOW_MS),
        Err(SqliteDelegationStoreError::Rule(DelegationError::Authority))
    ));
    assert!(unknown(env.store.slot("outsider")));
    Ok(())
}

#[test]
fn changed_command_body_conflicts_while_exact_replay_changes_nothing() -> TestResult {
    let env = Env::new()?;
    let command = cmd();
    env.store
        .create_root(&command, slot("a", 2, 30), &env.fence, NOW_MS)?;
    let events = env.events()?;
    env.store
        .create_root(&command, slot("a", 2, 30), &env.fence, NOW_MS)?;
    assert_eq!(env.events()?, events);
    assert!(matches!(
        env.store
            .create_root(&command, slot("b", 2, 30), &env.fence, NOW_MS),
        Err(SqliteDelegationStoreError::CommandConflict)
    ));
    assert!(unknown(env.store.slot("b")));
    assert_eq!(env.events()?, events);
    Ok(())
}

#[test]
fn stale_fence_is_rejected_without_state_change() -> TestResult {
    let env = Env::new()?;
    let stale = env.fence.clone();
    let env = env.reopen()?;
    assert!(env.fence.owner_epoch > stale.owner_epoch);
    let events = env.events()?;
    assert!(matches!(
        env.store
            .create_root(&cmd(), slot("other-root", 1, 10), &stale, NOW_MS),
        Err(SqliteDelegationStoreError::Unavailable(m)) if m == "admission operation mutation was fenced"
    ));
    assert!(unknown(env.store.slot("other-root")));
    assert_eq!(env.events()?, events);
    env.store
        .create_root(&cmd(), slot("other-root", 1, 10), &env.fence, NOW_MS)
        .map_err(|error| format!("current fence must still mutate: {error}"))?;
    Ok(())
}

#[test]
fn reopen_preserves_namespace_slot_and_allocation_digest() -> TestResult {
    let env = Env::new()?;
    let digest = env.store.allocation_digest("root")?;
    let root = env.store.slot("root")?;
    let namespace: String = env.fixture.raw()?.query_row(
        "SELECT namespace FROM work_delegation_namespace",
        [],
        |row| row.get(0),
    )?;
    let events = env.events()?;
    let env = env.reopen()?;
    let reopened: String = env.fixture.raw()?.query_row(
        "SELECT namespace FROM work_delegation_namespace",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(reopened, namespace);
    assert_eq!(env.store.allocation_digest("root")?, digest);
    assert_eq!(env.store.slot("root")?, root);
    assert_eq!(env.events()?, events);
    Ok(())
}

#[test]
fn allocator_namespace_is_not_silently_recreated() -> TestResult {
    let fixture = Env::new()?.close();
    let db = fixture.raw()?;
    db.execute_batch(
        "DROP TRIGGER work_delegation_namespace_no_delete;
         DELETE FROM work_delegation_namespace;",
    )?;
    assert_open_invalid(
        &fixture,
        "delegation schema differs from the canonical definition",
    );
    let count: i64 = db.query_row("SELECT count(*) FROM work_delegation_namespace", [], |r| {
        r.get(0)
    })?;
    assert_eq!(
        count, 0,
        "opening an issued store must not invent a replacement namespace"
    );
    Ok(())
}

#[test]
fn store_refuses_a_stale_schema_stamp() -> TestResult {
    let fixture = Env::new()?.close();
    fixture.raw()?.execute_batch(
        "PRAGMA ignore_check_constraints = ON;
         UPDATE chio_store_schema_versions SET version = 2 WHERE store_key = 'work_delegation';
         PRAGMA ignore_check_constraints = OFF;",
    )?;
    let error = fixture.open().err().ok_or("stale schema was admitted")?;
    assert!(matches!(
        error.downcast_ref::<SqliteServingOwnerError>(),
        Some(SqliteServingOwnerError::Schema(
            chio_store_sqlite::SchemaVersionError::StaleSchema {
                found: 2,
                current: 1
            }
        ))
    ));
    Ok(())
}

#[test]
fn store_refuses_populated_tables_without_a_schema_stamp() -> TestResult {
    let fixture = Env::new()?.close();
    fixture.raw()?.execute(
        "DELETE FROM chio_store_schema_versions WHERE store_key = 'work_delegation'",
        [],
    )?;
    let error = fixture.open().err().ok_or("missing stamp was admitted")?;
    assert!(matches!(error.downcast_ref::<SqliteServingOwnerError>(),
        Some(SqliteServingOwnerError::Schema(chio_store_sqlite::SchemaVersionError::MissingSchema { store_key })) if store_key == "work_delegation"));
    Ok(())
}

#[test]
fn store_refuses_a_missing_table() -> TestResult {
    let fixture = Env::new()?.close();
    fixture
        .raw()?
        .execute_batch("DROP TABLE work_delegation_events;")?;
    assert_open_invalid(
        &fixture,
        "delegation schema differs from the canonical definition",
    );
    Ok(())
}

#[test]
fn tampering_with_a_slot_row_fails_reopen() -> TestResult {
    let fixture = Env::new()?.close();
    fixture.raw()?.execute(
        "UPDATE work_delegation_slots SET allocated = 1 WHERE slot_id = 'root'",
        [],
    )?;
    assert_open_invalid(
        &fixture,
        "delegation slot state differs from its committed event",
    );
    Ok(())
}

#[test]
fn retired_dispatch_columns_and_actions_are_absent() -> TestResult {
    let env = Env::new()?;
    let db = env.fixture.raw()?;
    for column in ["selection", "revision", "dispatched"] {
        let present: i64 = db.query_row(
            "SELECT count(*) FROM pragma_table_info('work_delegation_slots') WHERE name = ?1",
            [column],
            |row| row.get(0),
        )?;
        assert_eq!(present, 0, "{column}");
    }
    let permits: i64 = db.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE name = 'work_delegation_permits'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(permits, 0);
    assert!(db
        .execute(
            "INSERT INTO work_delegation_commands (command_id, action, request_digest, slot_id)
             VALUES ('retired', 'seal', ?1, 'root')",
            [chio_core::sha256_hex(b"retired")],
        )
        .is_err());
    Ok(())
}
