//! Executor custody tests with explicit signed authorizer fixtures. These do
//! not qualify a kernel start route; the effects and ledger are real.

#![cfg(unix)]

use chio_core::crypto::{AuthorityRole, KeySet, RoleKeyResolver, RoleSigner, Signer};
use chio_core::{canonical_json_bytes, sha256_hex, Keypair};
use chio_kernel::admission_operation::{
    AdmissionDigest, AdmissionDispatchCommitBindingV1, AdmissionIdentifier, AdmissionOperationId,
    ProviderAttemptBindingV1, StoreMutationFence,
};
use chio_kernel::caller_delivery::*;
use chio_kernel::{
    AuthorityProfile, CallerExecutionReport, KernelAuthorities, KernelAuthoritiesSpec,
    KernelAuthoritySnapshot, KernelError,
};
use chio_store_sqlite::caller_execution_ledger::{
    CallerExecutionLedgerError, SqliteCallerExecutionLedger,
};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    directory: tempfile::TempDir,
    kernel: KernelAuthoritySnapshot,
    executor: RoleSigner,
    expected_executor: CallerExecutorIdentityV1,
    expected_invocation: CallerInvocationBindingV1,
    authorization: SignedCallerDispatchAuthorizationV1,
}

fn kernel_slots(dispatch_seed: u8) -> TestResult<Arc<KernelAuthorities>> {
    let slot = |role, seed| RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])));
    Ok(Arc::new(KernelAuthorities::new(
        KernelAuthoritiesSpec {
            receipt: slot(AuthorityRole::Receipt, 74),
            dispatch: slot(AuthorityRole::Dispatch, dispatch_seed),
            capability: slot(AuthorityRole::Capability, 75),
            checkpoint: Some(slot(AuthorityRole::Checkpoint, 76)),
            finding_pool: None,
            exempt_dsse: None,
        },
        AuthorityProfile::Checkpointing,
    )?))
}

fn original_kernel() -> TestResult<KernelAuthoritySnapshot> {
    Ok(KernelAuthoritySnapshot::new(
        kernel_slots(71)?,
        &BTreeMap::new(),
        &KeySet::default(),
    )?)
}

fn executor_key() -> Arc<Keypair> {
    Arc::new(Keypair::from_seed(&[72; 32]))
}

fn configured_executor() -> TestResult<(CallerExecutorIdentityV1, RoleSigner)> {
    let key = executor_key();
    let identity = CallerExecutorIdentityV1 {
        executor_id: AdmissionIdentifier::try_new("executor_id", "executor")?,
        public_key: key.public_key(),
        key_epoch: 7,
    };
    Ok((identity, RoleSigner::new(AuthorityRole::Subject, key)))
}

fn original_invocation() -> TestResult<CallerInvocationBindingV1> {
    Ok(CallerInvocationBindingV1 {
        operation_id: AdmissionOperationId::from_persisted(sha256_hex(
            b"executor-original-operation",
        ))?,
        request_id: AdmissionIdentifier::try_new("request_id", "request")?,
        request_binding_hash: AdmissionDigest::try_new(
            "request_binding_hash",
            sha256_hex(b"request"),
        )?,
        capability_id: AdmissionIdentifier::try_new("capability_id", "capability")?,
        capability_digest: AdmissionDigest::try_new(
            "capability_digest",
            sha256_hex(b"capability"),
        )?,
        server_id: AdmissionIdentifier::try_new("server_id", "server")?,
        tool_name: AdmissionIdentifier::try_new("tool_name", "mutate")?,
        parameters_digest: AdmissionDigest::try_new(
            "parameters_digest",
            sha256_hex(b"parameters"),
        )?,
    })
}

fn fixture() -> TestResult<Fixture> {
    let directory = tempfile::tempdir()?;
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
    let kernel = original_kernel()?;
    let (expected_executor, executor) = configured_executor()?;
    let expected_invocation = original_invocation()?;
    let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    let body = CallerDispatchAuthorizationBodyV1 {
        schema: CALLER_DISPATCH_AUTHORIZATION_SCHEMA.into(),
        signer: kernel.dispatch_id(),
        executor: expected_executor.clone(),
        invocation: expected_invocation.clone(),
        committed: CallerCommittedDispatchV1 {
            execution_nonce_id: AdmissionIdentifier::try_new("execution_nonce_id", "nonce")?,
            budget_hold_id: AdmissionIdentifier::try_new("budget_hold_id", "hold")?,
            frozen_context_digest: AdmissionDigest::try_new(
                "frozen_context_digest",
                sha256_hex(b"context"),
            )?,
            dispatch_commit: AdmissionDispatchCommitBindingV1 {
                committed_version: 9,
                coordinator_lease_id: AdmissionIdentifier::try_new(
                    "coordinator_lease_id",
                    "coordinator",
                )?,
                coordinator_lease_epoch: 3,
                store_fence: StoreMutationFence {
                    store_uuid: "authority".into(),
                    lease_id: "owner".into(),
                    owner_epoch: 3,
                },
                provider_attempt: Some(ProviderAttemptBindingV1 {
                    operation_id: expected_invocation.operation_id.as_str().into(),
                    attempt_id: "attempt".into(),
                    transport_id: "caller-report:server".into(),
                    transport_key_epoch: expected_executor.key_epoch,
                }),
                dispatch_launch: Default::default(),
            },
        },
        not_before_unix_ms: now - 1_000,
        expires_at_unix_ms: now + 30_000,
    };
    Ok(Fixture {
        directory,
        authorization: SignedCallerDispatchAuthorizationV1::sign(body, &kernel)?,
        kernel,
        executor,
        expected_executor,
        expected_invocation,
    })
}

impl Fixture {
    fn path(&self) -> std::path::PathBuf {
        self.directory.path().join("executor.sqlite3")
    }
    fn provision(&self, capacity: u32) -> TestResult<SqliteCallerExecutionLedger> {
        Ok(SqliteCallerExecutionLedger::provision(
            &self.path(),
            self.expected_executor.clone(),
            capacity,
        )?)
    }
    fn open(&self) -> TestResult<SqliteCallerExecutionLedger> {
        Ok(SqliteCallerExecutionLedger::open(
            &self.path(),
            self.expected_executor.clone(),
        )?)
    }
    fn rotated_kernel(&self) -> TestResult<KernelAuthoritySnapshot> {
        let history = BTreeMap::from([(
            AuthorityRole::Dispatch,
            KeySet::from_untrusted_keys([self.kernel.dispatch_key().clone()])?,
        )]);
        Ok(self
            .kernel
            .next(kernel_slots(73)?, &history, &KeySet::default())?)
    }

    fn assert_unclaimed(&self) -> TestResult {
        let connection = rusqlite::Connection::open(self.path())?;
        let counts: (i64, i64) = connection.query_row(
            "SELECT (SELECT count(*) FROM caller_executor_claims),
                    (SELECT count(*) FROM caller_executor_reports)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(counts, (0, 0));
        Ok(())
    }

    fn assert_binding_refused_before_claim(
        &self,
        original: &KernelAuthoritySnapshot,
        invocation: &CallerInvocationBindingV1,
        executor: &RoleSigner,
    ) -> TestResult {
        let ledger = self.provision(1)?;
        let effects = AtomicUsize::new(0);
        let result =
            ledger.execute_once(&self.authorization, original, invocation, executor, || {
                effects.fetch_add(1, Ordering::SeqCst);
                returned()
            });
        assert!(matches!(
            result,
            Err(CallerExecutionLedgerError::Authentication(
                CallerDeliveryError::Binding
            ))
        ));
        assert_eq!(effects.load(Ordering::SeqCst), 0);
        self.assert_unclaimed()?;
        self.execute(&ledger, || {
            effects.fetch_add(1, Ordering::SeqCst);
            returned()
        })?;
        assert_eq!(effects.load(Ordering::SeqCst), 1);
        Ok(())
    }

    fn execute(
        &self,
        ledger: &SqliteCallerExecutionLedger,
        effect: impl FnOnce() -> Result<CallerExecutionReport, KernelError>,
    ) -> Result<SignedCallerDeliveryReportV1, CallerExecutionLedgerError> {
        ledger.execute_once(
            &self.authorization,
            &self.kernel,
            &self.expected_invocation,
            &self.executor,
            effect,
        )
    }
}

fn returned() -> Result<CallerExecutionReport, KernelError> {
    Ok(CallerExecutionReport {
        output: serde_json::json!({"effect": "complete"}),
        realized_cost: None,
    })
}

#[test]
fn completed_delivery_replays_the_exact_report_after_reopen_without_another_effect() -> TestResult {
    let fixture = fixture()?;
    assert!(
        fixture.open().is_err(),
        "restart cannot provision missing history"
    );
    let ledger = fixture.provision(2)?;
    let effects = AtomicUsize::new(0);
    let first = fixture.execute(&ledger, || {
        effects.fetch_add(1, Ordering::SeqCst);
        returned()
    })?;
    drop(ledger);
    let ledger = fixture.open()?;
    let replay = fixture.execute(&ledger, || {
        effects.fetch_add(1, Ordering::SeqCst);
        returned()
    })?;
    replay.verify(
        &fixture.authorization,
        &fixture.kernel,
        &fixture.expected_executor,
        &fixture.expected_invocation,
    )?;
    assert_eq!(
        canonical_json_bytes(&first)?,
        canonical_json_bytes(&replay)?
    );
    let connection = rusqlite::Connection::open(fixture.path())?;
    let (claim_key, report_key): (String, String) = connection.query_row(
        "SELECT c.kernel_key, r.kernel_key FROM caller_executor_claims c
         JOIN caller_executor_reports r ON r.operation_id = c.operation_id
         WHERE c.operation_id = ?1",
        [fixture.expected_invocation.operation_id.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let dispatch_id = fixture.kernel.dispatch_key().id().to_hex();
    for stored in [claim_key, report_key] {
        assert_eq!(stored.len(), 64);
        assert!(stored
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
        assert_eq!(stored, dispatch_id);
    }
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    assert!(
        fixture.provision(2).is_err(),
        "provision cannot replace history"
    );
    Ok(())
}

#[test]
fn expired_permission_can_replay_a_retained_report_but_cannot_execute() -> TestResult {
    let mut fixture = fixture()?;
    let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    let mut body = fixture.authorization.authorization.clone();
    body.expires_at_unix_ms = now + 2_000;
    fixture.authorization = SignedCallerDispatchAuthorizationV1::sign(body, &fixture.kernel)?;
    let ledger = fixture.provision(2)?;
    let first = fixture.execute(&ledger, returned)?;
    drop(ledger);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?
        < fixture.authorization.authorization.expires_at_unix_ms
    {
        if std::time::Instant::now() >= deadline {
            return Err("test clock did not reach permission expiry".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let ledger = fixture.open()?;
    let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    assert!(matches!(
        fixture.authorization.verify_for_claim(
            &fixture.kernel,
            &fixture.expected_executor,
            &fixture.expected_invocation,
            now,
        ),
        Err(CallerDeliveryError::Expired)
    ));
    let invoked = AtomicUsize::new(0);
    let replay = fixture.execute(&ledger, || {
        invoked.fetch_add(1, Ordering::SeqCst);
        returned()
    })?;
    assert_eq!(replay.canonical_bytes()?, first.canonical_bytes()?);
    assert_eq!(invoked.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn substituted_key_epoch_or_physical_ledger_fails_closed() -> TestResult {
    let fixture = fixture()?;
    let ledger = fixture.provision(2)?;
    fixture.execute(&ledger, returned)?;
    for change_key in [false, true] {
        let mut identity = fixture.expected_executor.clone();
        if change_key {
            identity.public_key = fixture.kernel.dispatch_key().clone();
        } else {
            identity.key_epoch += 1;
        }
        assert!(SqliteCallerExecutionLedger::open(&fixture.path(), identity).is_err());
    }
    let connection = rusqlite::Connection::open(fixture.path())?;
    let copy = fixture.directory.path().join("substituted.sqlite3");
    connection.execute("VACUUM INTO ?1", [copy.to_str().ok_or("test path")?])?;
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600))?;
    // VACUUM INTO defaults to a different journal profile. Match that profile
    // so this negative control actually reaches the physical-identity check.
    let copied = rusqlite::Connection::open(&copy)?;
    copied.execute_batch("PRAGMA journal_mode=WAL")?;
    drop(copied);
    assert!(
        matches!(SqliteCallerExecutionLedger::open(
            &copy,
            fixture.expected_executor.clone(),
        ), Err(CallerExecutionLedgerError::Storage(message)) if message.contains("physical ledger")),
        "a copied ledger cannot acquire the original physical identity"
    );
    // Keep the original file recoverable, but remove its configured pathname.
    std::fs::rename(
        fixture.path(),
        fixture.directory.path().join("retained.sqlite3"),
    )?;
    let invoked = AtomicUsize::new(0);
    assert!(fixture
        .execute(&ledger, || {
            invoked.fetch_add(1, Ordering::SeqCst);
            returned()
        })
        .is_err());
    assert_eq!(invoked.load(Ordering::SeqCst), 0);
    assert!(fixture.open().is_err());
    Ok(())
}

#[test]
fn failed_or_panicking_effect_retains_an_unknown_attempt_across_restart() -> TestResult {
    for panic_effect in [false, true] {
        let fixture = fixture()?;
        let ledger = fixture.provision(2)?;
        let result = fixture.execute(&ledger, || {
            if panic_effect {
                panic!("executor effect interruption");
            }
            Err(KernelError::ToolServerError("lost downstream reply".into()))
        });
        assert!(matches!(
            result,
            Err(CallerExecutionLedgerError::OutcomeUnknown)
        ));
        drop(ledger);
        let ledger = fixture.open()?;
        let count = AtomicUsize::new(0);
        assert!(matches!(
            fixture.execute(&ledger, || {
                count.fetch_add(1, Ordering::SeqCst);
                returned()
            }),
            Err(CallerExecutionLedgerError::OutcomeUnknown)
        ));
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }
    Ok(())
}

#[test]
fn independent_connections_race_one_operation_without_holding_sqlite_across_effect() -> TestResult {
    let fixture = fixture()?;
    let first = fixture.provision(2)?;
    let second = fixture.open()?;
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let count = AtomicUsize::new(0);
    std::thread::scope(|scope| -> TestResult {
        let fixture = &fixture;
        let count = &count;
        let worker = scope.spawn(move || {
            fixture.execute(&first, || {
                count.fetch_add(1, Ordering::SeqCst);
                entered_tx
                    .send(())
                    .map_err(|error| KernelError::Internal(error.to_string()))?;
                release_rx
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .map_err(|error| KernelError::Internal(error.to_string()))?;
                returned()
            })
        });
        entered_rx.recv_timeout(std::time::Duration::from_secs(10))?;
        let duplicate = fixture.execute(&second, || {
            count.fetch_add(1, Ordering::SeqCst);
            returned()
        });
        release_tx.send(())?;
        assert!(matches!(
            duplicate,
            Err(CallerExecutionLedgerError::OutcomeUnknown)
        ));
        worker.join().map_err(|_| "executor worker panicked")??;
        Ok(())
    })?;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn another_attempt_or_kernel_signing_key_cannot_create_a_second_execution() -> TestResult {
    let fixture = fixture()?;
    let ledger = fixture.provision(2)?;
    fixture.execute(&ledger, returned)?;
    let effects = AtomicUsize::new(0);
    let rotated = fixture.rotated_kernel()?;
    for original in [&fixture.kernel, &rotated] {
        let mut body = fixture.authorization.authorization.clone();
        body.signer = original.dispatch_id();
        if original.dispatch_id() == fixture.kernel.dispatch_id() {
            body.committed
                .dispatch_commit
                .provider_attempt
                .as_mut()
                .ok_or("attempt")?
                .attempt_id = "replacement-attempt".into();
        }
        let changed = SignedCallerDispatchAuthorizationV1::sign(body, original)?;
        // Both alternatives authenticate. The existing operation owns its one claim.
        changed.verify_historical(
            original,
            &fixture.expected_executor,
            &fixture.expected_invocation,
        )?;
        let denied = ledger.execute_once(
            &changed,
            original,
            &fixture.expected_invocation,
            &fixture.executor,
            || {
                effects.fetch_add(1, Ordering::SeqCst);
                returned()
            },
        );
        assert!(matches!(
            denied,
            Err(CallerExecutionLedgerError::Storage(_))
        ));
    }
    assert_eq!(effects.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn expired_or_untrusted_authorization_never_claims_or_invokes() -> TestResult {
    let fixture = fixture()?;
    let ledger = fixture.provision(1)?;
    let mut body = fixture.authorization.authorization.clone();
    body.expires_at_unix_ms = body.not_before_unix_ms + 1;
    let expired = SignedCallerDispatchAuthorizationV1::sign(body, &fixture.kernel)?;
    let rotated = fixture.rotated_kernel()?;
    let mut body = fixture.authorization.authorization.clone();
    body.signer = rotated.dispatch_id();
    let untrusted = SignedCallerDispatchAuthorizationV1::sign(body, &rotated)?;
    let effects = AtomicUsize::new(0);
    for (authorization, expected_error) in [
        (&expired, CallerDeliveryError::Expired),
        (&untrusted, CallerDeliveryError::Binding),
    ] {
        let result = ledger.execute_once(
            authorization,
            &fixture.kernel,
            &fixture.expected_invocation,
            &fixture.executor,
            || {
                effects.fetch_add(1, Ordering::SeqCst);
                returned()
            },
        );
        assert!(matches!(
            result,
            Err(CallerExecutionLedgerError::Authentication(error)) if error == expected_error
        ));
        fixture.assert_unclaimed()?;
    }
    assert_eq!(effects.load(Ordering::SeqCst), 0);
    fixture.execute(&ledger, returned)?;
    Ok(())
}

#[test]
fn wrong_executor_role_with_the_same_key_is_refused_before_claim_and_effect() -> TestResult {
    let fixture = fixture()?;
    let wrong_role = RoleSigner::new(AuthorityRole::Dispatch, executor_key());
    assert_eq!(
        wrong_role.public_key()?,
        fixture.expected_executor.public_key
    );
    fixture.assert_binding_refused_before_claim(
        &fixture.kernel,
        &fixture.expected_invocation,
        &wrong_role,
    )
}

#[test]
fn substituted_subject_key_is_refused_before_claim_and_effect() -> TestResult {
    let fixture = fixture()?;
    let other = RoleSigner::new(
        AuthorityRole::Subject,
        Arc::new(Keypair::from_seed(&[77; 32])),
    );
    assert_ne!(other.public_key()?, fixture.expected_executor.public_key);
    fixture.assert_binding_refused_before_claim(
        &fixture.kernel,
        &fixture.expected_invocation,
        &other,
    )
}

#[test]
fn verify_only_dispatch_history_cannot_replace_the_original_before_claim_and_effect() -> TestResult
{
    let fixture = fixture()?;
    let rotated = fixture.rotated_kernel()?;
    assert_ne!(rotated.dispatch_id(), fixture.kernel.dispatch_id());
    assert_eq!(
        rotated.resolve(AuthorityRole::Dispatch, &fixture.kernel.dispatch_id()),
        Some(fixture.kernel.dispatch_key().clone())
    );
    fixture.assert_binding_refused_before_claim(
        &rotated,
        &fixture.expected_invocation,
        &fixture.executor,
    )
}

#[test]
fn substituted_invocation_is_refused_before_claim_and_effect() -> TestResult {
    let fixture = fixture()?;
    let mut invocation = fixture.expected_invocation.clone();
    invocation.parameters_digest =
        AdmissionDigest::try_new("parameters_digest", sha256_hex(b"other"))?;
    fixture.assert_binding_refused_before_claim(&fixture.kernel, &invocation, &fixture.executor)
}

#[test]
fn full_ledger_and_changed_schema_do_not_reset_retained_claims() -> TestResult {
    let fixture = fixture()?;
    let ledger = fixture.provision(1)?;
    fixture.execute(&ledger, returned)?;
    let mut body = fixture.authorization.authorization.clone();
    let operation = sha256_hex(b"second-operation");
    let mut second_invocation = fixture.expected_invocation.clone();
    second_invocation.operation_id = AdmissionOperationId::from_persisted(&operation)?;
    body.invocation = second_invocation.clone();
    body.committed
        .dispatch_commit
        .provider_attempt
        .as_mut()
        .ok_or("attempt")?
        .operation_id = operation;
    let second = SignedCallerDispatchAuthorizationV1::sign(body, &fixture.kernel)?;
    assert!(matches!(
        ledger.execute_once(
            &second,
            &fixture.kernel,
            &second_invocation,
            &fixture.executor,
            returned
        ),
        Err(CallerExecutionLedgerError::Capacity)
    ));
    let connection = rusqlite::Connection::open(fixture.path())?;
    for statement in [
        "DELETE FROM caller_executor_claims",
        "UPDATE caller_executor_claims SET claim_id='replacement'",
        "DELETE FROM caller_executor_reports",
        "INSERT OR REPLACE INTO caller_executor_claims SELECT * FROM caller_executor_claims",
        "DELETE FROM caller_executor_clock",
        "UPDATE caller_executor_clock SET high_water_unix_ms=1",
        "INSERT OR REPLACE INTO caller_executor_clock SELECT * FROM caller_executor_clock",
    ] {
        assert!(
            connection.execute(statement, []).is_err(),
            "allowed {statement}"
        );
    }
    connection.execute_batch("DROP TRIGGER caller_executor_claims_no_delete")?;
    assert!(fixture.execute(&ledger, returned).is_err());
    drop(ledger);
    assert!(
        fixture.open().is_err(),
        "restart cannot repair a missing barrier"
    );
    Ok(())
}

#[test]
fn claimed_attempt_survives_process_death_without_redispatch() -> TestResult {
    use std::io::Write;
    use std::os::unix::process::ExitStatusExt;
    const CHILD_ROOT: &str = "CHIO_CALLER_LEDGER_M3_CHILD_ROOT";
    const CHILD_CUT: &str = "CHIO_CALLER_LEDGER_M3_CHILD_CUT";
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let root = std::path::PathBuf::from(root);
        let authorization = SignedCallerDispatchAuthorizationV1::from_canonical_bytes(
            &std::fs::read(root.join("authorization.json"))?,
        )?;
        // Restore the host selections independently of the recovered wire bytes.
        let kernel = original_kernel()?;
        let (expected_executor, executor) = configured_executor()?;
        let expected_invocation = original_invocation()?;
        let ledger =
            SqliteCallerExecutionLedger::open(&root.join("executor.sqlite3"), expected_executor)?;
        let cut = std::env::var(CHILD_CUT)?;
        ledger.execute_once(
            &authorization,
            &kernel,
            &expected_invocation,
            &executor,
            || {
                if cut != "before-effect" {
                    let mut file = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(root.join("effect"))
                        .map_err(|error| KernelError::Internal(error.to_string()))?;
                    file.write_all(b"effect\n")
                        .and_then(|()| file.sync_all())
                        .map_err(|error| KernelError::Internal(error.to_string()))?;
                }
                if cut == "after-report" {
                    return returned();
                }
                let mut marker = std::fs::File::create(root.join("cutpoint"))
                    .map_err(|error| KernelError::Internal(error.to_string()))?;
                marker
                    .write_all(cut.as_bytes())
                    .and_then(|()| marker.sync_all())
                    .map_err(|error| KernelError::Internal(error.to_string()))?;
                std::process::abort();
            },
        )?;
        if cut == "after-report" {
            // The caller has received no report. Only the executor's durable
            // ledger can recover it after this process exits abruptly.
            let mut marker = std::fs::File::create(root.join("cutpoint"))?;
            marker.write_all(cut.as_bytes())?;
            marker.sync_all()?;
            std::process::abort();
        }
        return Err("child did not reach its abort cutpoint".into());
    }
    for cut in ["before-effect", "after-effect", "after-report"] {
        let fixture = fixture()?;
        drop(fixture.provision(2)?);
        std::fs::write(
            fixture.directory.path().join("authorization.json"),
            fixture.authorization.canonical_bytes()?,
        )?;
        let mut child = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "claimed_attempt_survives_process_death_without_redispatch",
                "--nocapture",
            ])
            .env(CHILD_ROOT, fixture.directory.path())
            .env(CHILD_CUT, cut)
            .stdout(std::process::Stdio::null())
            .spawn()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                child.kill()?;
                child.wait()?;
                return Err("executor crash child exceeded its deadline".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert_eq!(
            status.signal(),
            Some(6),
            "child failed outside its selected cutpoint: {cut}"
        );
        assert_eq!(
            std::fs::read_to_string(fixture.directory.path().join("cutpoint"))?,
            cut
        );
        let effect = fixture.directory.path().join("effect");
        if cut != "before-effect" {
            assert_eq!(std::fs::read(&effect)?, b"effect\n");
        } else {
            assert!(!effect.exists());
        }
        let ledger = fixture.open()?;
        let invoked = AtomicUsize::new(0);
        let replay = fixture.execute(&ledger, || {
            invoked.fetch_add(1, Ordering::SeqCst);
            returned()
        });
        if cut == "after-report" {
            let report = replay?;
            report.verify(
                &fixture.authorization,
                &fixture.kernel,
                &fixture.expected_executor,
                &fixture.expected_invocation,
            )?;
            assert_eq!(report.report.output, returned()?.output);
            let connection = rusqlite::Connection::open(fixture.path())?;
            let retained: Vec<u8> =
                connection.query_row("SELECT report FROM caller_executor_reports", [], |row| {
                    row.get(0)
                })?;
            assert_eq!(report.canonical_bytes()?, retained);
        } else {
            assert!(matches!(
                replay,
                Err(CallerExecutionLedgerError::OutcomeUnknown)
            ));
        }
        assert_eq!(invoked.load(Ordering::SeqCst), 0);
        if cut != "before-effect" {
            assert_eq!(std::fs::read(effect)?, b"effect\n");
        }
    }
    Ok(())
}

#[path = "caller_execution_ledger/injected_clock.rs"]
mod injected_clock;
