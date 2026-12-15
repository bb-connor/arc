use super::super::super::state::Host;
use super::*;
use chio_core::crypto::AuthorityRole;
use std::os::unix::fs::PermissionsExt;

struct EngineDouble {
    receipts: super::super::test_enrollment::Enrollment,
    root: tempfile::TempDir,
    _guard: std::sync::MutexGuard<'static, ()>,
}

impl EngineDouble {
    fn new(scenario: serde_json::Value) -> Result<Self, Box<dyn std::error::Error>> {
        let receipts = super::super::test_enrollment::Enrollment::new()?;
        let guard = ENGINE_FIXTURE
            .lock()
            .map_err(|_| "engine fixture lock poisoned")?;
        let root = tempfile::tempdir()?;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
        let executable = root.path().join("docker.py");
        std::fs::write(
            &executable,
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/process_host/engine_double.py"
            )),
        )?;
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))?;
        *ENGINE_COMMAND
            .lock()
            .map_err(|_| "engine test lock poisoned")? = Some(executable);
        let engine = Self {
            receipts,
            root,
            _guard: guard,
        };
        engine.scenario(scenario)?;
        Ok(engine)
    }

    fn scenario(&self, scenario: serde_json::Value) -> std::io::Result<()> {
        std::fs::write(
            self.root.path().join("scenario.json"),
            serde_json::to_vec(&scenario)?,
        )
    }

    fn host(&self) -> Result<(std::path::PathBuf, std::path::PathBuf), Box<dyn std::error::Error>> {
        let policy = self.root.path().join("policy.yaml");
        std::fs::write(&policy, "kernel:\n  max_capability_ttl: 3600\n  durable_admission_mode: all\ncapabilities:\n  default:\n    tools:\n      - server: chio-ipc\n        tool: '*'\n        operations: [invoke, delegate]\n        ttl: 3600\n")?;
        let config = self.root.path().join("config.json");
        std::fs::write(
            &config,
            serde_json::to_vec(&serde_json::json!({
                "schema": "chio.process.host.v1", "policy": policy,
                "mailboxes": [{"id": "jobs"}],
                "limits": {"max_processes": 1, "max_depth": 0, "max_calls": 10},
                "root_subject_seed_file": self.receipts.seed_file("root", AuthorityRole::Subject)?,
                "manifest_seed_file": self.receipts.seed_file("manifest", AuthorityRole::Manifest)?,
            }))?,
        )?;
        let state = self.root.path().join("host");
        self.receipts.provision(&state)?;
        super::super::super::provision::init(
            &config,
            &state,
            None,
            None,
            None,
            &self.receipts.trust,
            &self.receipts.kernel_roles,
        )?;
        let plan = self.root.path().join("plan.json");
        std::fs::write(
            &plan,
            serde_json::to_vec(&serde_json::json!({
                "schema": "chio.process.run.v1", "max_parallel": 1,
                "workers": [{"process": "root", "command": ["/usr/bin/python3"],
                    "cwd": "/work", "max_attempts": 3, "timeout_seconds": 10,
                    "container": {"image": format!("sha256:{}", "1".repeat(64))}}]
            }))?,
        )?;
        Ok((state, plan))
    }
}

impl Drop for EngineDouble {
    fn drop(&mut self) {
        if let Ok(mut transport) = ATTACHMENT_TRANSPORT.lock() {
            *transport = None;
        }
        if let Ok(mut command) = ENGINE_COMMAND.lock() {
            *command = None;
        }
    }
}

#[test]
fn cancellation_before_create_preserves_cleanup_without_starting(
) -> Result<(), Box<dyn std::error::Error>> {
    let fixture = EngineDouble::new(serde_json::json!({}))?;
    let (state, path) = fixture.host()?;
    let host = Host::open(
        &state,
        true,
        &fixture.receipts.trust,
        &fixture.receipts.kernel_roles,
    )?;
    let plan: super::super::plan::Plan = serde_json::from_slice(&std::fs::read(path)?)?;
    let mut journal = Journal::open(&host, &plan)?;
    let worker = journal.workers[0].clone();
    let attempt = journal.start(&worker)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let lease = journal.reserve_container(&worker.process, attempt, engine().await?.id)?;
        let writer = journal.container_writer()?;
        let (_cancel, cancelled) = tokio::sync::watch::channel(true);
        let control = AttemptControl {
            authority: std::sync::Arc::new(LaunchAuthority::load(&host, &fixture.receipts.trust)?),
            cancellation: Some(cancelled),
        };
        let (result, cleanup) = run(
            writer,
            lease,
            worker,
            state.join("worker.sock"),
            b"{}\n".to_vec(),
            attempt,
            control,
        )
        .await;
        let outcome = result?;
        assert_eq!(
            (outcome.success, outcome.reason.as_str()),
            (false, "process_cancelled")
        );
        assert_eq!(journal.containers()?.len(), 1);
        assert!(!fixture.root.path().join("starts").exists());
        cleanup.run().await?;
        assert!(journal.containers()?.is_empty());
        Ok::<_, Box<dyn std::error::Error>>(())
    })
}

#[test]
fn cancellation_after_attachment_keeps_custody_until_removal_is_confirmed(
) -> Result<(), Box<dyn std::error::Error>> {
    for cleanup_failure in [false, true] {
        let fixture = EngineDouble::new(serde_json::json!({
            "worker_status": "running", "start_sleep": 30, "cleanup_failure": cleanup_failure
        }))?;
        let (state, path) = fixture.host()?;
        let host = Host::open(
            &state,
            true,
            &fixture.receipts.trust,
            &fixture.receipts.kernel_roles,
        )?;
        let plan: super::super::plan::Plan = serde_json::from_slice(&std::fs::read(path)?)?;
        let mut journal = Journal::open(&host, &plan)?;
        let worker = journal.workers[0].clone();
        let attempt = journal.start(&worker)?;
        let socket = state.join("worker.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket)?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let lease = journal.reserve_container(&worker.process, attempt, engine().await?.id)?;
            let writer = journal.container_writer()?;
            let (cancel, cancelled) = tokio::sync::watch::channel(false);
            let control = AttemptControl {
                authority: std::sync::Arc::new(LaunchAuthority::load(&host, &fixture.receipts.trust)?),
                cancellation: Some(cancelled),
            };
            let signal = async {
                tokio::time::timeout(Duration::from_secs(10), async {
                    while !fixture.root.path().join("bootstrapped").exists() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await?;
                cancel.send(true)?;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let ((result, cleanup), signalled) = tokio::join!(
                run(
                    writer,
                    lease,
                    worker,
                    socket,
                    b"{}\n".to_vec(),
                    attempt,
                    control
                ),
                signal
            );
            signalled?;
            assert_eq!(
                std::fs::read_to_string(fixture.root.path().join("starts"))?,
                "1"
            );
            if cleanup_failure {
                let failure = result.err().ok_or("unconfirmed removal accepted")?;
                let CliError::Chio(failure) = failure else {
                    return Err("container cleanup returned an unregistered error".into());
                };
                assert_eq!(failure.code().as_str(), "urn:chio:error:cli:other");
                assert_eq!(failure.message(), "process host: local Docker control client exited (exit_1); preserve state and engine for recovery");
                assert_eq!(journal.containers()?.len(), 1);
                fixture.scenario(serde_json::json!({}))?;
            } else {
                let outcome = result?;
                assert_eq!(
                    (outcome.success, outcome.reason.as_str()),
                    (false, "process_cancelled")
                );
                assert!(journal.containers()?.is_empty());
            }
            cleanup.run().await?;
            assert!(journal.containers()?.is_empty());
            Ok::<_, Box<dyn std::error::Error>>(())
        })?;
    }
    Ok(())
}

fn attachment_error_after_request(lease: &Lease) -> Result<Spawned, CliError> {
    use std::io::Write;
    // Only external request delivery is substituted. The fixture starts its
    // owned worker before reporting a lost client-supervision result. Real
    // production run/inspection/journal/cleanup decide what this error means.
    let id = lease
        .id
        .as_deref()
        .ok_or_else(|| error("missing fixture ID"))?;
    let mut client = command(&strings(&["start", "--attach", "--interactive", id]))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    client
        .stdin
        .take()
        .ok_or_else(|| error("missing fixture stdin"))?
        .write_all(b"{}\n")?;
    if !client.wait()?.success() {
        return Err(error("fixture start failed before transport fault"));
    }
    Err(std::io::Error::other("attachment transport failed after request delivery").into())
}

#[test]
fn attachment_error_preserves_authoritative_exit_and_uncertainty(
) -> Result<(), Box<dyn std::error::Error>> {
    for (scenario, completed, retained) in [
        (serde_json::json!({}), true, 0),
        (serde_json::json!({"cleanup_failure": true}), true, 1),
        (serde_json::json!({"worker_status": "running"}), false, 0),
        (serde_json::json!({"worker_status": "dead"}), false, 0),
        (serde_json::json!({"worker_status": "paused"}), false, 0),
        (
            serde_json::json!({"oom_killed": true, "worker_exit": 137}),
            false,
            0,
        ),
        (serde_json::json!({"changed_identity": true}), false, 1),
        (serde_json::json!({"inspect_failure": true}), false, 1),
    ] {
        let engine = EngineDouble::new(scenario.clone())?;
        *ATTACHMENT_TRANSPORT
            .lock()
            .map_err(|_| "attachment lock poisoned")? = Some(attachment_error_after_request);
        let (state, plan) = engine.host()?;
        if scenario.get("oom_killed").is_some() {
            let mut definition: serde_json::Value = serde_json::from_slice(&std::fs::read(&plan)?)?;
            definition["workers"][0]["max_attempts"] = serde_json::json!(1);
            std::fs::write(&plan, serde_json::to_vec(&definition)?)?;
        }
        let failure = super::super::run(
            &state,
            &plan,
            &engine.receipts.trust,
            &engine.receipts.kernel_roles,
        )
        .err()
        .ok_or("client failure must fail the command")?;
        if retained == 0 {
            assert!(
                failure.to_string().contains("attachment transport failed"),
                "{failure}"
            );
        }
        let db = rusqlite::Connection::open(state.join("runner.db"))?;
        let snapshot: (String, u32, String) = db.query_row(
            "SELECT state,attempts,outcome FROM run_workers",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(
            snapshot.0,
            if completed { "completed" } else { "failed" },
            "{scenario}"
        );
        assert_eq!(snapshot.1, 1, "{scenario}");
        if completed {
            assert_eq!(snapshot.2, "exit_0");
        }
        if scenario.get("oom_killed").is_some() {
            assert_eq!(snapshot.2, "container_memory_ceiling");
        }
        if scenario
            .get("worker_status")
            .is_some_and(|status| status == "dead" || status == "paused")
        {
            assert_eq!(snapshot.2, "container_state_unknown");
        }
        assert!(
            std::fs::read_to_string(state.join("run-logs/root-1.stderr"))?
                .contains("attachment transport failed after request delivery")
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM run_containers", [], |row| row
                .get::<_, i64>(0))?,
            retained,
            "{scenario}"
        );
        engine.scenario(serde_json::json!({}))?;
        assert_eq!(
            super::super::run(
                &state,
                &plan,
                &engine.receipts.trust,
                &engine.receipts.kernel_roles
            )
            .is_ok(),
            completed
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM run_containers", [], |row| row
                .get::<_, i64>(0))?,
            0
        );
        assert_eq!(
            db.query_row("SELECT attempts FROM run_workers", [], |row| row
                .get::<_, i64>(0))?,
            1
        );
        assert_eq!(
            std::fs::read_to_string(engine.root.path().join("starts"))?,
            "1"
        );
    }
    Ok(())
}

#[test]
fn completion_survives_cleanup_debt_and_restart() -> Result<(), Box<dyn std::error::Error>> {
    let engine = EngineDouble::new(serde_json::json!({"cleanup_failure": true}))?;
    let (state, plan) = engine.host()?;
    assert!(
        super::super::run(
            &state,
            &plan,
            &engine.receipts.trust,
            &engine.receipts.kernel_roles
        )
        .is_err(),
        "cleanup debt cannot report a complete run"
    );
    let db = rusqlite::Connection::open(state.join("runner.db"))?;
    let snapshot: (String, u32, String) =
        db.query_row("SELECT state,attempts,outcome FROM run_workers", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    assert_eq!(snapshot, ("completed".into(), 1, "exit_0".into()));
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM run_containers", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    engine.scenario(serde_json::json!({}))?;
    super::super::run(
        &state,
        &plan,
        &engine.receipts.trust,
        &engine.receipts.kernel_roles,
    )?;
    assert_eq!(
        std::fs::read_to_string(engine.root.path().join("starts"))?,
        "1"
    );
    assert_eq!(
        db.query_row("SELECT attempts FROM run_workers", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM run_containers", [], |r| r
            .get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[test]
fn create_rejection_requires_positive_empty_inventory() -> Result<(), Box<dyn std::error::Error>> {
    for (create, retained) in [("rejected", 0), ("unconfirmed", 1), ("response_lost", 1)] {
        let engine = EngineDouble::new(serde_json::json!({"create": create}))?;
        let (state, plan) = engine.host()?;
        assert!(super::super::run(
            &state,
            &plan,
            &engine.receipts.trust,
            &engine.receipts.kernel_roles
        )
        .is_err());
        let db = rusqlite::Connection::open(state.join("runner.db"))?;
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM run_containers", [], |r| r
                .get::<_, i64>(0))?,
            retained,
            "{create}"
        );
        assert!(!engine.root.path().join("starts").exists());
    }
    Ok(())
}

#[test]
fn diagnostic_failure_does_not_erase_completed_exit() -> Result<(), Box<dyn std::error::Error>> {
    let engine = EngineDouble::new(serde_json::json!({"start_output": 3 * 1024 * 1024}))?;
    let (state, plan) = engine.host()?;
    assert!(
        super::super::run(
            &state,
            &plan,
            &engine.receipts.trust,
            &engine.receipts.kernel_roles
        )
        .is_err(),
        "output diagnostic must fail the command"
    );
    let db = rusqlite::Connection::open(state.join("runner.db"))?;
    assert_eq!(
        db.query_row("SELECT state FROM run_workers", [], |r| r
            .get::<_, String>(0))?,
        "completed"
    );
    engine.scenario(serde_json::json!({}))?;
    super::super::run(
        &state,
        &plan,
        &engine.receipts.trust,
        &engine.receipts.kernel_roles,
    )?;
    assert_eq!(
        std::fs::read_to_string(engine.root.path().join("starts"))?,
        "1"
    );
    Ok(())
}

#[test]
fn controlled_limits_retain_worker_restart_budget() -> Result<(), Box<dyn std::error::Error>> {
    for (scenario, reason) in [
        (
            serde_json::json!({"worker_status": "running", "start_sleep": 3}),
            "timeout",
        ),
        (
            serde_json::json!({"worker_status": "running", "start_output": 3 * 1024 * 1024}),
            "output_ceiling",
        ),
    ] {
        let engine = EngineDouble::new(scenario)?;
        let (state, plan) = engine.host()?;
        let mut definition: serde_json::Value = serde_json::from_slice(&std::fs::read(&plan)?)?;
        definition["workers"][0]["timeout_seconds"] = serde_json::json!(1);
        definition["workers"][0]["max_attempts"] = serde_json::json!(2);
        std::fs::write(&plan, serde_json::to_vec(&definition)?)?;
        assert!(super::super::run(
            &state,
            &plan,
            &engine.receipts.trust,
            &engine.receipts.kernel_roles
        )
        .is_err());
        let db = rusqlite::Connection::open(state.join("runner.db"))?;
        let snapshot: (String, u32, String) = db.query_row(
            "SELECT state,attempts,outcome FROM run_workers",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(snapshot, ("failed".into(), 2, reason.into()));
        assert_eq!(
            std::fs::read_to_string(engine.root.path().join("starts"))?,
            "2"
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM run_containers", [], |row| row
                .get::<_, i64>(0))?,
            0
        );
    }
    Ok(())
}

#[test]
fn ready_completion_is_durable_before_interruption() -> Result<(), Box<dyn std::error::Error>> {
    let engine = EngineDouble::new(serde_json::json!({}))?;
    let (state, path) = engine.host()?;
    let host = Host::open(
        &state,
        true,
        &engine.receipts.trust,
        &engine.receipts.kernel_roles,
    )?;
    let plan: super::super::plan::Plan = serde_json::from_slice(&std::fs::read(path)?)?;
    let mut journal = Journal::open(&host, &plan)?;
    let worker = journal.workers[0].clone();
    let attempt = journal.start(&worker)?;
    let logs = chio_control_plane::prepare_private_directory(&state.join("run-logs"))?;
    let service = chio_process::worker::WorkerService::new(host.runtime.clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut active = tokio::task::JoinSet::new();
        let done = active.spawn(async move {
            super::super::Attempt {
                index: 0,
                attempt,
                secret: "test-only-secret".into(),
                cleanup: None,
                diagnostics: None,
                result: Ok(Outcome {
                    success: true,
                    reason: "exit_0".into(),
                    usage: Usage::default(),
                    stdout: vec![],
                    stderr: vec![],
                    diagnostic: None,
                }),
            }
        });
        while !done.is_finished() {
            tokio::task::yield_now().await;
        }
        match super::super::next_event(&mut active, std::future::ready(())).await {
            super::super::Event::Completed(result) => {
                super::super::record_attempt(&host, &mut journal, &logs, &service, &result?)?;
            }
            _ => return Err("completion was lost to a ready interruption".into()),
        }
        let snapshot = journal.snapshots()?;
        assert_eq!(
            (snapshot[0].state.as_str(), snapshot[0].attempts),
            ("completed", 1)
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    Ok(())
}

#[test]
fn journal_without_v1_columns_is_refused_at_open() -> Result<(), Box<dyn std::error::Error>> {
    for (table, column) in [
        ("run_containers", "create_rejected"),
        ("run_workers", "cpu_ms"),
        ("run_workers", "peak_resident_bytes"),
    ] {
        let engine = EngineDouble::new(serde_json::json!({"create": "response_lost"}))?;
        let (state, plan) = engine.host()?;
        assert!(super::super::run(
            &state,
            &plan,
            &engine.receipts.trust,
            &engine.receipts.kernel_roles
        )
        .is_err());
        let db = rusqlite::Connection::open(state.join("runner.db"))?;
        db.execute_batch(&format!("ALTER TABLE {table} DROP COLUMN {column}"))?;
        let refusal = match super::super::run(
            &state,
            &plan,
            &engine.receipts.trust,
            &engine.receipts.kernel_roles,
        ) {
            Ok(()) => return Err(format!("{table} without {column} was opened").into()),
            Err(error) => error.to_string(),
        };
        assert!(
            refusal.contains(&format!(
                "process host: runner journal table {table} does not have the v1 columns"
            )),
            "{refusal}"
        );
        assert_eq!(
            db.query_row("SELECT attempts FROM run_workers", [], |row| row
                .get::<_, i64>(0))?,
            1
        );
        assert!(!engine.root.path().join("starts").exists());
    }
    Ok(())
}

#[test]
fn observed_container_states() -> Result<(), Box<dyn std::error::Error>> {
    for (status, running, started, reason, expected, success) in [
        (
            "created",
            false,
            "0001-01-01T00:00:00Z",
            "exit_1",
            "container_never_started",
            false,
        ),
        (
            "running",
            true,
            "2026-01-01T00:00:00Z",
            "exit_1",
            "container_attachment_lost",
            false,
        ),
        (
            "running",
            true,
            "2026-01-01T00:00:00Z",
            "timeout",
            "timeout",
            false,
        ),
        (
            "running",
            true,
            "2026-01-01T00:00:00Z",
            "output_ceiling",
            "output_ceiling",
            false,
        ),
        (
            "unknown",
            false,
            "2026-01-01T00:00:00Z",
            "exit_0",
            "container_state_unknown",
            false,
        ),
        (
            "exited",
            true,
            "2026-01-01T00:00:00Z",
            "exit_0",
            "container_attachment_lost",
            false,
        ),
        (
            "exited",
            false,
            "0001-01-01T00:00:00Z",
            "exit_0",
            "container_state_unknown",
            false,
        ),
        (
            "exited",
            false,
            "not-a-timestamp",
            "exit_0",
            "container_state_unknown",
            false,
        ),
        (
            "exited",
            false,
            "2026-01-01T00:00:00Z",
            "exit_1",
            "exit_0",
            true,
        ),
        (
            "exited",
            false,
            "2026-01-01T00:00:00Z",
            "output_ceiling",
            "exit_0",
            true,
        ),
    ] {
        let record: Record = serde_json::from_value(serde_json::json!({
            "id": "a".repeat(64), "name": "/chio-run-test", "labels": {},
            "running": running, "status": status, "started_at": started,
            "exit_code": 0, "oom_killed": false,
        }))?;
        let mut outcome = Outcome {
            success: reason == "exit_0",
            reason: reason.into(),
            usage: Usage::default(),
            stdout: vec![],
            stderr: vec![],
            diagnostic: None,
        };
        classify(&record, &mut outcome);
        assert_eq!(
            (outcome.success, outcome.reason.as_str()),
            (success, expected),
            "{status}/{started}/{reason}"
        );
    }
    Ok(())
}

const ATTACHMENT_MARKER: &str = "chio container still running after attachment ended";

fn running_record() -> Result<Record, serde_json::Error> {
    serde_json::from_value(serde_json::json!({
        "id": "a".repeat(64), "name": "/chio-run-test", "labels": {},
        "running": true, "status": "running", "started_at": "2026-01-01T00:00:00Z",
        "exit_code": 0, "oom_killed": false,
    }))
}

fn client_outcome(reason: &str, stderr: &[u8]) -> Outcome {
    Outcome {
        success: reason == "exit_0",
        reason: reason.into(),
        usage: Usage::default(),
        stdout: vec![],
        stderr: stderr.to_vec(),
        diagnostic: None,
    }
}

#[test]
fn attachment_loss_keeps_fixed_client_reason_in_private_log(
) -> Result<(), Box<dyn std::error::Error>> {
    let private = b"time=\"2026-10-07T18:59:22Z\" level=error msg=\"error waiting for container: unexpected EOF\"\n";
    for (reason, client) in [
        ("exit_0", "exit_zero"),
        ("exit_1", "exit_error"),
        ("exit_125", "exit_engine"),
        ("exit_137", "exit_other"),
        ("exit_255", "exit_other"),
        ("signal", "signal"),
        ("worker_io_failed", "killed_bootstrap"),
        ("runner_interrupted", "killed_interrupt"),
        ("container_attachment_error", "unobserved"),
    ] {
        let mut outcome = client_outcome(reason, private);
        classify(&running_record()?, &mut outcome);
        assert_eq!(
            (
                outcome.success,
                outcome.reason.as_str(),
                outcome.diagnostic.as_deref()
            ),
            (false, "container_attachment_lost", None),
            "{reason}"
        );
        let mut expected =
            format!("{ATTACHMENT_MARKER}: reason {reason}, client {client}\n").into_bytes();
        expected.extend_from_slice(private);
        assert_eq!(
            String::from_utf8_lossy(&outcome.stderr),
            String::from_utf8_lossy(&expected),
            "{reason}"
        );
    }
    Ok(())
}

#[test]
fn attachment_marker_never_copies_unfixed_reason_or_stream_text(
) -> Result<(), Box<dyn std::error::Error>> {
    let credential = "chio-test-credential-7f3a91";
    let stderr = format!("--env=CHIO_TOKEN={credential} --mount src=/run/chio/private.sock\n");
    for reason in [
        format!("exit_1 {credential}"),
        format!("Error response from daemon: {credential}"),
        "exit_+1".to_owned(),
        "exit_007".to_owned(),
        "exit_256".to_owned(),
        "exit_-1".to_owned(),
        "exit_".to_owned(),
        String::new(),
    ] {
        let mut outcome = client_outcome(&reason, stderr.as_bytes());
        classify(&running_record()?, &mut outcome);
        assert_eq!(outcome.reason, "container_attachment_lost", "{reason}");
        let text = String::from_utf8(outcome.stderr)?;
        let (marker, rest) = text.split_once('\n').ok_or("missing marker line")?;
        assert_eq!(
            marker,
            format!("{ATTACHMENT_MARKER}: reason unclassified, client unclassified"),
            "{reason}"
        );
        assert_eq!(rest, stderr, "{reason}");
    }
    Ok(())
}

#[test]
fn attachment_marker_is_limited_to_the_attachment_loss_mapping(
) -> Result<(), Box<dyn std::error::Error>> {
    let private = b"worker stderr\n";
    for (status, running, started, reason, diagnostic, expected) in [
        (
            "running",
            true,
            "2026-01-01T00:00:00Z",
            "timeout",
            None,
            "timeout",
        ),
        (
            "running",
            true,
            "2026-01-01T00:00:00Z",
            "output_ceiling",
            None,
            "output_ceiling",
        ),
        (
            "running",
            true,
            "2026-01-01T00:00:00Z",
            "timeout",
            Some("output_ceiling"),
            "timeout",
        ),
        (
            "running",
            true,
            "2026-01-01T00:00:00Z",
            "exit_1",
            Some("output_ceiling"),
            "output_ceiling",
        ),
        (
            "exited",
            false,
            "2026-01-01T00:00:00Z",
            "exit_1",
            None,
            "exit_0",
        ),
        (
            "created",
            false,
            "0001-01-01T00:00:00Z",
            "exit_1",
            None,
            "container_never_started",
        ),
        (
            "unknown",
            false,
            "2026-01-01T00:00:00Z",
            "exit_1",
            None,
            "container_state_unknown",
        ),
    ] {
        let record: Record = serde_json::from_value(serde_json::json!({
            "id": "a".repeat(64), "name": "/chio-run-test", "labels": {},
            "running": running, "status": status, "started_at": started,
            "exit_code": 0, "oom_killed": false,
        }))?;
        let mut outcome = client_outcome(reason, private);
        outcome.diagnostic = diagnostic.map(str::to_owned);
        classify(&record, &mut outcome);
        assert_eq!(outcome.reason, expected, "{status}/{reason}/{diagnostic:?}");
        assert!(
            outcome.stderr.starts_with(private),
            "{status}/{reason}/{diagnostic:?}"
        );
        assert_eq!(
            String::from_utf8(outcome.stderr)?
                .matches(ATTACHMENT_MARKER)
                .count(),
            0,
            "{status}/{reason}/{diagnostic:?}"
        );
    }
    Ok(())
}

#[test]
fn attachment_loss_stays_terminal_and_names_fixed_client_reason(
) -> Result<(), Box<dyn std::error::Error>> {
    for (scenario, transport, outcome, marker) in [
        (
            serde_json::json!({"worker_status": "running", "attach_exit": 125}),
            false,
            "container_attachment_lost",
            Some("reason exit_125, client exit_engine"),
        ),
        (
            serde_json::json!({"worker_status": "running", "attach_exit": 1}),
            false,
            "container_attachment_lost",
            Some("reason exit_1, client exit_error"),
        ),
        (
            serde_json::json!({"worker_status": "running"}),
            true,
            "container_state_unknown",
            Some("reason container_attachment_error, client unobserved"),
        ),
        (serde_json::json!({}), false, "exit_0", None),
    ] {
        let engine = EngineDouble::new(scenario.clone())?;
        if transport {
            *ATTACHMENT_TRANSPORT
                .lock()
                .map_err(|_| "attachment lock poisoned")? = Some(attachment_error_after_request);
        }
        let (state, plan) = engine.host()?;
        assert_eq!(
            super::super::run(
                &state,
                &plan,
                &engine.receipts.trust,
                &engine.receipts.kernel_roles
            )
            .is_ok(),
            marker.is_none(),
            "{scenario}"
        );
        let db = rusqlite::Connection::open(state.join("runner.db"))?;
        let snapshot: (String, u32, String) = db.query_row(
            "SELECT state,attempts,outcome FROM run_workers",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let finished = if marker.is_some() {
            "failed"
        } else {
            "completed"
        };
        assert_eq!(snapshot, (finished.into(), 1, outcome.into()), "{scenario}");
        assert_eq!(
            std::fs::read_to_string(engine.root.path().join("starts"))?,
            "1",
            "{scenario}"
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM run_containers", [], |row| row
                .get::<_, i64>(0))?,
            0,
            "{scenario}"
        );
        let log = std::fs::read_to_string(state.join("run-logs/root-1.stderr"))?;
        match marker {
            Some(fixed) => {
                let (first, rest) = log.split_once('\n').ok_or("missing marker line")?;
                assert_eq!(first, format!("{ATTACHMENT_MARKER}: {fixed}"), "{scenario}");
                if transport {
                    assert!(
                        rest.contains("attachment transport failed after request delivery"),
                        "{scenario}"
                    );
                } else {
                    assert_eq!(rest, "", "{scenario}");
                }
            }
            None => assert_eq!(log, "", "{scenario}"),
        }
    }
    Ok(())
}

#[test]
fn confirmed_launch_is_signed_before_the_bootstrap_is_released(
) -> Result<(), Box<dyn std::error::Error>> {
    let engine = EngineDouble::new(serde_json::json!({}))?;
    let (state, plan) = engine.host()?;
    super::super::run(
        &state,
        &plan,
        &engine.receipts.trust,
        &engine.receipts.kernel_roles,
    )?;
    assert!(engine.root.path().join("bootstrapped").exists());
    let records = engine.receipts.launch_records(&state)?;
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.state, CageEnforcementState::FullyEnforced);
    assert_eq!((record.process_id.as_str(), record.attempt), ("root", 1));
    assert_eq!(record.container_id, "a".repeat(64));
    assert_eq!(record.image_id, format!("sha256:{}", "1".repeat(64)));
    assert_eq!(record.engine_identity, "test-engine");
    assert_eq!(record.started_at.as_deref(), Some("2026-01-01T00:00:00Z"));
    assert!(record.failure_class.is_none());
    assert!(record.failed_at_unix_ms.is_none());
    assert_eq!(
        record.inspected_config_digest.as_deref(),
        Some(record.profile_digest.as_str())
    );
    Ok(())
}

#[test]
fn any_profile_deviation_is_rejected_before_start() -> Result<(), Box<dyn std::error::Error>> {
    for drift in [
        serde_json::json!({"CapDrop": []}),
        serde_json::json!({"CapAdd": ["NET_ADMIN"]}),
        serde_json::json!({"SecurityOpt": ["no-new-privileges:true", "seccomp=unconfined"]}),
        serde_json::json!({"Privileged": true}),
        serde_json::json!({"NetworkMode": "bridge"}),
        serde_json::json!({"ReadonlyRootfs": false}),
        serde_json::json!({"Binds": ["/:/host"]}),
        serde_json::json!({"Mounts": []}),
        serde_json::json!({"Tmpfs": {"/tmp": "rw,size=16m"}}),
        serde_json::json!({"Memory": 0}),
        serde_json::json!({"PidsLimit": null}),
        serde_json::json!({"UsernsMode": "host"}),
        serde_json::json!({"Ulimits": []}),
        serde_json::json!({"Init": false}),
    ] {
        let engine = EngineDouble::new(serde_json::json!({"config_drift": drift}))?;
        let (state, plan) = engine.host()?;
        let failure = super::super::run(
            &state,
            &plan,
            &engine.receipts.trust,
            &engine.receipts.kernel_roles,
        )
        .err()
        .ok_or("a deviating container must fail the run")?;
        assert!(
            failure
                .to_string()
                .contains("differs from the fixed worker profile"),
            "{drift}: {failure}"
        );
        assert!(!engine.root.path().join("starts").exists(), "{drift}");
        let records = engine.receipts.launch_records(&state)?;
        assert_eq!(records.len(), 1, "{drift}");
        let record = &records[0];
        assert_eq!(record.state, CageEnforcementState::Rejected, "{drift}");
        assert_eq!(
            record.failure_class,
            Some(chio_process::ContainerLaunchFailure::ProfileMismatch),
            "{drift}"
        );
        assert!(record.inspected_config_digest.is_none(), "{drift}");
        assert!(record.started_at.is_none(), "{drift}");
        assert!(record.failed_at_unix_ms.is_some(), "{drift}");
        let db = rusqlite::Connection::open(state.join("runner.db"))?;
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM run_containers", [], |row| row
                .get::<_, i64>(0))?,
            0,
            "{drift}"
        );
    }
    Ok(())
}

#[test]
fn unconfirmed_start_withholds_the_bootstrap() -> Result<(), Box<dyn std::error::Error>> {
    for scenario in [
        serde_json::json!({"exit_before_bootstrap": true}),
        serde_json::json!({"config_drift_after_start": {"NetworkMode": "host"}}),
    ] {
        let engine = EngineDouble::new(scenario.clone())?;
        let (state, plan) = engine.host()?;
        assert!(
            super::super::run(
                &state,
                &plan,
                &engine.receipts.trust,
                &engine.receipts.kernel_roles
            )
            .is_err(),
            "{scenario}"
        );
        assert_eq!(
            std::fs::read_to_string(engine.root.path().join("starts"))?,
            "1",
            "{scenario}"
        );
        assert!(
            !engine.root.path().join("bootstrapped").exists(),
            "{scenario}"
        );
        let records = engine.receipts.launch_records(&state)?;
        assert_eq!(records.len(), 1, "{scenario}");
        assert_eq!(
            records[0].state,
            CageEnforcementState::BootstrapFailed,
            "{scenario}"
        );
        assert_eq!(
            records[0].failure_class,
            Some(chio_process::ContainerLaunchFailure::StartUnconfirmed),
            "{scenario}"
        );
        assert!(records[0].inspected_config_digest.is_none(), "{scenario}");
        assert!(records[0].started_at.is_none(), "{scenario}");
        assert!(records[0].failed_at_unix_ms.is_some(), "{scenario}");
        let db = rusqlite::Connection::open(state.join("runner.db"))?;
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM run_containers", [], |row| row
                .get::<_, i64>(0))?,
            0,
            "{scenario}"
        );
    }
    Ok(())
}
