mod support;

use std::sync::{Arc, Mutex, OnceLock};

use chio_core_types::capability::token::CapabilityToken;
use chio_core_types::crypto::{
    AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleKeyResolver, RoleSigner, Signer,
};
use chio_kernel::{
    KernelError, NestedFlowBridge, ToolInvocationContext, ToolServerConnection, Verdict,
};
use chio_process::{ChildSubmission, ProcessError, ProcessRegistry, ProcessRuntime};
use serde_json::{json, Value};
use support::Result;

#[path = "child_submission/caller_clock.rs"]
mod caller_clock;

/// Seeds of the "read" template's default spawn identity pool.
const POOL: [u8; 8] = [100, 101, 102, 103, 104, 105, 106, 107];

/// Install the root's Subject signer and the "read" template's spawn pool,
/// as a host does from its operator seed files when it opens the registry.
fn provision(registry: &ProcessRegistry, pool: &[u8]) -> Result {
    registry.provision_signers(&[("root".to_owned(), support::parent_signer())])?;
    registry.add_spawn_pool(
        "read",
        pool.iter()
            .map(|seed| support::subject_signer(*seed))
            .collect(),
    )?;
    Ok(())
}

struct Probe(Arc<Mutex<Vec<ToolInvocationContext>>>);

#[async_trait::async_trait]
impl ToolServerConnection for Probe {
    fn server_id(&self) -> &str {
        "tools"
    }
    fn tool_names(&self) -> Vec<String> {
        vec!["append".to_owned(), "read".to_owned()]
    }
    async fn invoke(
        &self,
        _: &str,
        _: Value,
        _: Option<&mut dyn NestedFlowBridge>,
    ) -> std::result::Result<Value, KernelError> {
        Err(KernelError::Internal("context required".to_owned()))
    }
    async fn invoke_with_context(
        &self,
        context: &ToolInvocationContext,
        _: Value,
        _: Option<&mut dyn NestedFlowBridge>,
    ) -> std::result::Result<Value, KernelError> {
        self.0
            .lock()
            .map_err(|_| KernelError::Internal("probe poisoned".to_owned()))?
            .push(context.clone());
        Ok(json!({"bound": true}))
    }
}

fn submit(
    registry: &ProcessRegistry,
    context: &ToolInvocationContext,
    input: &Value,
) -> std::result::Result<chio_process::ChildWork, ProcessError> {
    let keys = support::capability_keys()
        .map_err(|_| ProcessError::Invalid("test Capability keys failed"))?;
    registry.submit_child(
        ChildSubmission {
            context,
            template: "read",
            input,
            budget_share_bps: 1000,
            max_submissions: 128,
            capability_keys: Some(&keys),
        },
        |parent, signer, subject| {
            support::child(
                parent,
                signer,
                &uuid::Uuid::new_v4().to_string(),
                subject,
                support::scope(&["read"]),
            )
            .map_err(|_| ProcessError::Invalid("test issuance failed"))
        },
    )
}

#[tokio::test]
async fn child_key_work_and_call_binding_commit_together_and_cannot_be_rebound() -> Result {
    let directory = tempfile::tempdir()?;
    let contexts = Arc::new(Mutex::new(Vec::new()));
    let kernel = support::kernel(directory.path(), Box::new(Probe(contexts.clone())))?;
    let runtime = ProcessRuntime::open(directory.path().join("process.db"), kernel.clone())?;
    support::root(&runtime, &kernel, 20)?;
    let registry = runtime.registry();
    provision(&registry, &POOL)?;
    assert!(matches!(
        registry.provision_signers(&[("root".to_owned(), support::subject_signer(7))]),
        Err(ProcessError::Conflict)
    ));
    for key in ["first", "rollback", "third"] {
        let request = runtime.tool_request(
            "root",
            key,
            "tools",
            "append",
            json!({"parent_id": "forged"}),
        )?;
        assert_eq!(
            runtime.invoke("root", key, &request).await?.verdict,
            Verdict::Allow
        );
    }
    let contexts = contexts.lock().map_err(|_| "poisoned")?.clone();
    let first = submit(&registry, &contexts[0], &json!({"task": 1}))?;
    assert_eq!(first.parent, "root");
    assert_eq!(first.process, "dyn_1");
    assert_eq!(
        submit(&registry, &contexts[0], &json!({"task": 1}))?.process,
        first.process
    );
    assert!(matches!(
        submit(&registry, &contexts[0], &json!({"task": 2})),
        Err(ProcessError::Conflict)
    ));
    let keys = support::capability_keys()?;
    let failed = registry.submit_child(
        ChildSubmission {
            context: &contexts[1],
            template: "read",
            input: &Value::Null,
            budget_share_bps: 1000,
            max_submissions: 128,
            capability_keys: Some(&keys),
        },
        |_, _, _| Err(ProcessError::Invalid("issuance fault")),
    );
    assert!(failed.is_err());
    assert_eq!(registry.child_work()?.len(), 1);
    let db = rusqlite::Connection::open(directory.path().join("process.db"))?;
    assert_eq!(
        db.query_row("SELECT count(*) FROM process_delegation_keys", [], |r| r
            .get::<_, u32>(0))?,
        2
    );
    // Fail after the process and key inserts to exercise SQL transaction rollback.
    db.execute_batch("CREATE TRIGGER fail_child_work BEFORE INSERT ON process_child_work BEGIN SELECT RAISE(ABORT,'test work commit fault'); END;")?;
    assert!(submit(&registry, &contexts[1], &json!({"task": 2})).is_err());
    assert_eq!(
        db.query_row("SELECT count(*) FROM processes", [], |r| r.get::<_, u32>(0))?,
        2
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM process_delegation_keys", [], |r| r
            .get::<_, u32>(0))?,
        2
    );
    db.execute_batch("DROP TRIGGER fail_child_work")?;
    let second = submit(&registry, &contexts[1], &json!({"task": 2}))?;
    assert_eq!(second.process, "dyn_2");
    registry.wait_for_children(
        &contexts[0],
        std::slice::from_ref(&first.process),
        |_, _| Ok(()),
    )?;
    assert!(registry
        .wait_for_children(
            &contexts[0],
            std::slice::from_ref(&second.process),
            |_, _| Err(ProcessError::Invalid("cycle"))
        )
        .is_err());
    assert_eq!(
        registry.worker_waits()?.get("root"),
        Some(&vec![first.process])
    );
    runtime.cancel("root")?;
    assert!(matches!(
        submit(&registry, &contexts[2], &Value::Null),
        Err(ProcessError::Cancelled(_))
    ));
    assert_eq!(registry.child_work()?.len(), 2);
    Ok(())
}

/// Submit one dynamic child with the given Capability keys and issuance.
fn submit_with(
    registry: &ProcessRegistry,
    context: &ToolInvocationContext,
    keys: Option<&dyn RoleKeyResolver>,
    issue: impl FnOnce(
        &CapabilityToken,
        &RoleSigner,
        &PublicKey,
    ) -> std::result::Result<CapabilityToken, ProcessError>,
) -> std::result::Result<chio_process::ChildWork, ProcessError> {
    registry.submit_child(
        ChildSubmission {
            context,
            template: "read",
            input: &Value::Null,
            budget_share_bps: 1000,
            max_submissions: 128,
            capability_keys: keys,
        },
        issue,
    )
}

#[tokio::test]
async fn dynamic_children_verify_issuer_and_links_under_host_capability_keys() -> Result {
    let directory = tempfile::tempdir()?;
    let contexts = Arc::new(Mutex::new(Vec::new()));
    let kernel = support::kernel(directory.path(), Box::new(Probe(contexts.clone())))?;
    let runtime = ProcessRuntime::open(directory.path().join("process.db"), kernel.clone())?;
    support::root(&runtime, &kernel, 20)?;
    let registry = runtime.registry();
    provision(&registry, &POOL)?;
    let request = runtime.tool_request("root", "only", "tools", "append", Value::Null)?;
    assert_eq!(
        runtime.invoke("root", "only", &request).await?.verdict,
        Verdict::Allow
    );
    let context = contexts
        .lock()
        .map_err(|_| "poisoned")?
        .first()
        .cloned()
        .ok_or("missing context")?;
    let valid = |parent: &CapabilityToken, signer: &RoleSigner, subject: &PublicKey| {
        support::child(parent, signer, "valid", subject, support::scope(&["read"]))
            .map_err(|_| ProcessError::Invalid("test issuance failed"))
    };

    // A missing resolver is refused before issuance runs.
    let attempted = std::sync::atomic::AtomicBool::new(false);
    let missing = submit_with(&registry, &context, None, |parent, signer, subject| {
        attempted.store(true, std::sync::atomic::Ordering::SeqCst);
        valid(parent, signer, subject)
    });
    assert!(matches!(
        missing,
        Err(ProcessError::Invalid(
            "dynamic child verification requires Capability keys"
        ))
    ));
    assert!(!attempted.load(std::sync::atomic::Ordering::SeqCst));

    // The issuer key enrolled under another role does not verify the child.
    let wrong_role =
        DisjointRoleKeys::from_pins([(AuthorityRole::Subject, support::issuer().public_key())])?;
    assert!(matches!(
        submit_with(&registry, &context, Some(&wrong_role), valid),
        Err(ProcessError::Invalid(
            "dynamic child capability failed verification"
        ))
    ));

    // A validly issued child whose delegation hop carries another body's
    // signature is refused.
    let keys = support::capability_keys()?;
    let broken = submit_with(
        &registry,
        &context,
        Some(&keys),
        |parent, signer, subject| {
            let scope = support::scope(&["read"]);
            let fault = |_| ProcessError::Invalid("test issuance failed");
            let mut chain =
                support::delegation_chain(parent, signer, subject, &scope).map_err(fault)?;
            let other = support::delegation_chain(
                parent,
                signer,
                &Keypair::generate().public_key(),
                &scope,
            )
            .map_err(fault)?;
            let (Some(link), Some(foreign)) = (chain.last_mut(), other.last()) else {
                return Err(ProcessError::Invalid("test chain is empty"));
            };
            link.signature = foreign.signature.clone();
            support::signed_child(parent, signer, "broken", subject, scope, chain).map_err(fault)
        },
    );
    assert!(matches!(
        broken,
        Err(ProcessError::Invalid(
            "dynamic child capability failed verification"
        ))
    ));
    assert!(registry.child_work()?.is_empty());

    let admitted = submit_with(&registry, &context, Some(&keys), valid)?;
    assert_eq!(admitted.process, "dyn_1");
    Ok(())
}

struct CrashServer {
    registry: Arc<OnceLock<ProcessRegistry>>,
    crash: bool,
}

#[tokio::test]
async fn settled_joins_preserve_ownership_and_atomically_replace_the_persistent_wait_mode() -> Result
{
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("process.db");
    let contexts = Arc::new(Mutex::new(Vec::new()));
    let kernel = support::kernel(directory.path(), Box::new(Probe(contexts.clone())))?;
    let runtime = ProcessRuntime::open(&path, kernel.clone())?;
    support::root(&runtime, &kernel, 20)?;
    let registry = runtime.registry();
    provision(&registry, &POOL)?;
    for key in ["first", "second"] {
        let request = runtime.tool_request("root", key, "tools", "append", Value::Null)?;
        assert_eq!(
            runtime.invoke("root", key, &request).await?.verdict,
            Verdict::Allow
        );
    }
    let captured = contexts.lock().map_err(|_| "poisoned")?.clone();
    let first = submit(&registry, &captured[0], &Value::Null)?.process;
    let second = submit(&registry, &captured[1], &Value::Null)?.process;
    let join = |registry: &ProcessRegistry, child: &str| {
        registry.wait_for_settled_children(&captured[0], &[child.to_owned()], |_, _| Ok(()))
    };
    join(&registry, &first)?;
    let reopened = ProcessRegistry::open(&path, &kernel)?;
    assert!(reopened.worker_wait("root")?.ok_or("missing wait")?.settled);
    assert_eq!(
        reopened.worker_waits()?.get("root"),
        Some(&vec![first.clone()])
    );
    assert!(reopened
        .wait_for_settled_children(
            &captured[0],
            std::slice::from_ref(&second),
            |parent, graph| {
                assert_eq!(parent, "root");
                assert_eq!(graph.get(parent), Some(&vec![second.clone()]));
                Err(ProcessError::Invalid("cycle"))
            }
        )
        .is_err());
    assert_eq!(
        reopened.worker_waits()?.get("root"),
        Some(&vec![first.clone()])
    );
    reopened.wait_for_children(&captured[0], std::slice::from_ref(&first), |_, _| Ok(()))?;
    assert!(!reopened.worker_wait("root")?.ok_or("missing wait")?.settled);
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch("CREATE TRIGGER fail_settled_wait BEFORE INSERT ON process_settled_waits BEGIN SELECT RAISE(ABORT,'test wait mode fault'); END;")?;
    assert!(join(&reopened, &second).is_err());
    assert_eq!(
        reopened.worker_waits()?.get("root"),
        Some(&vec![first.clone()])
    );
    assert!(!reopened.worker_wait("root")?.ok_or("missing wait")?.settled);
    db.execute_batch("DROP TRIGGER fail_settled_wait")?;
    join(&reopened, &second)?;
    for children in [
        vec![],
        vec![first.clone(), first.clone()],
        vec!["unknown".to_owned()],
        vec!["root".to_owned()],
    ] {
        assert!(reopened
            .wait_for_settled_children(&captured[0], &children, |_, _| Ok(()))
            .is_err());
    }
    // A scheduler must never combine children from one version with another
    // version's mode while an independently connected service replaces the join.
    let writer = ProcessRegistry::open(&path, &kernel)?;
    let context = captured[0].clone();
    let strict_child = first.clone();
    let settled_child = second.clone();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let other = barrier.clone();
    let writing = std::thread::spawn(move || -> std::result::Result<(), ProcessError> {
        other.wait();
        for _ in 0..100 {
            writer
                .wait_for_children(&context, std::slice::from_ref(&strict_child), |_, _| Ok(()))?;
            writer.wait_for_settled_children(
                &context,
                std::slice::from_ref(&settled_child),
                |_, _| Ok(()),
            )?;
        }
        Ok(())
    });
    barrier.wait();
    for _ in 0..400 {
        let wait = reopened
            .worker_wait("root")?
            .ok_or("missing concurrent wait")?;
        assert_eq!(
            wait.children,
            vec![if wait.settled {
                second.clone()
            } else {
                first.clone()
            }]
        );
    }
    writing.join().map_err(|_| "join writer panicked")??;
    assert!(reopened.worker_wait("unknown").is_err());
    assert!(reopened.worker_wait(&first)?.is_none());
    let request = runtime.tool_request(&first, "child-call", "tools", "read", Value::Null)?;
    assert_eq!(
        runtime
            .invoke(&first, "child-call", &request)
            .await?
            .verdict,
        Verdict::Allow
    );
    let child_context = contexts
        .lock()
        .map_err(|_| "poisoned")?
        .last()
        .cloned()
        .ok_or("missing context")?;
    assert!(reopened
        .wait_for_settled_children(&child_context, std::slice::from_ref(&second), |_, _| Ok(()))
        .is_err());
    runtime.cancel("root")?;
    assert!(matches!(
        join(&reopened, &first),
        Err(ProcessError::Cancelled(_))
    ));
    assert_eq!(reopened.worker_waits()?.get("root"), Some(&vec![second]));
    assert!(reopened.worker_wait("root")?.ok_or("missing wait")?.settled);
    Ok(())
}

#[tokio::test]
async fn the_same_capability_attached_to_two_processes_is_not_a_parent_selector() -> Result {
    let directory = tempfile::tempdir()?;
    let contexts = Arc::new(Mutex::new(Vec::new()));
    let kernel = support::kernel(directory.path(), Box::new(Probe(contexts.clone())))?;
    let runtime = ProcessRuntime::open(directory.path().join("process.db"), kernel.clone())?;
    let capability = support::root(&runtime, &kernel, 5)?;
    runtime.create_root("alias", &capability, support::limits(5))?;
    let request = runtime.tool_request(
        "root",
        "ambiguous",
        "tools",
        "append",
        json!({"parent_id": "root"}),
    )?;
    assert_eq!(
        runtime.invoke("root", "ambiguous", &request).await?.verdict,
        Verdict::Allow
    );
    let contexts = contexts.lock().map_err(|_| "poisoned")?;
    assert!(matches!(
        runtime.registry().caller(&contexts[0]),
        Err(ProcessError::Conflict)
    ));
    assert!(matches!(
        submit(&runtime.registry(), &contexts[0], &Value::Null),
        Err(ProcessError::Conflict)
    ));
    assert!(runtime.registry().child_work()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn independent_registries_serialize_duplicate_submission_and_cancellation() -> Result {
    let directory = tempfile::tempdir()?;
    let contexts = Arc::new(Mutex::new(Vec::new()));
    let kernel = support::kernel(directory.path(), Box::new(Probe(contexts.clone())))?;
    let runtime = ProcessRuntime::open(directory.path().join("process.db"), kernel.clone())?;
    support::root(&runtime, &kernel, 5)?;
    provision(&runtime.registry(), &POOL)?;
    for key in ["duplicate", "cancel-race"] {
        let request = runtime.tool_request("root", key, "tools", "append", Value::Null)?;
        assert_eq!(
            runtime.invoke("root", key, &request).await?.verdict,
            Verdict::Allow
        );
    }
    let contexts = contexts.lock().map_err(|_| "poisoned")?.clone();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut submissions = Vec::new();
    for _ in 0..2 {
        let registry = ProcessRegistry::open(directory.path().join("process.db"), &kernel)?;
        provision(&registry, &POOL)?;
        let context = contexts[0].clone();
        let barrier = barrier.clone();
        submissions.push(std::thread::spawn(move || {
            barrier.wait();
            submit(&registry, &context, &Value::Null)
        }));
    }
    for submission in submissions {
        assert_eq!(
            submission
                .join()
                .map_err(|_| "submission panicked")??
                .process,
            "dyn_1"
        );
    }
    assert_eq!(runtime.registry().child_work()?.len(), 1);
    let registry = ProcessRegistry::open(directory.path().join("process.db"), &kernel)?;
    provision(&registry, &POOL)?;
    let context = contexts[1].clone();
    let other_barrier = barrier.clone();
    let submission = std::thread::spawn(move || {
        other_barrier.wait();
        submit(&registry, &context, &Value::Null)
    });
    barrier.wait();
    runtime.cancel("root")?;
    match submission.join().map_err(|_| "submission panicked")? {
        Ok(child) => assert_eq!(
            runtime.process(&child.process)?.state,
            chio_process::ProcessState::Cancelled
        ),
        Err(failure) => assert!(matches!(failure, ProcessError::Cancelled(_))),
    }
    for child in runtime.registry().child_work()? {
        assert_eq!(
            runtime.process(&child.process)?.state,
            chio_process::ProcessState::Cancelled
        );
    }
    Ok(())
}

#[async_trait::async_trait]
impl ToolServerConnection for CrashServer {
    fn server_id(&self) -> &str {
        "tools"
    }
    fn tool_names(&self) -> Vec<String> {
        vec!["append".to_owned()]
    }
    async fn invoke(
        &self,
        _: &str,
        _: Value,
        _: Option<&mut dyn NestedFlowBridge>,
    ) -> std::result::Result<Value, KernelError> {
        Err(KernelError::Internal("context required".to_owned()))
    }
    async fn invoke_with_context(
        &self,
        context: &ToolInvocationContext,
        arguments: Value,
        _: Option<&mut dyn NestedFlowBridge>,
    ) -> std::result::Result<Value, KernelError> {
        let registry = self
            .registry
            .get()
            .ok_or_else(|| KernelError::Internal("not provisioned".to_owned()))?;
        let child = submit(registry, context, &arguments)
            .map_err(|_| KernelError::Internal("submission failed".to_owned()))?;
        if self.crash {
            std::process::exit(73);
        }
        Ok(json!({"process": child.process}))
    }
}

#[test]
fn child_committed_before_host_death_is_not_redispatched_when_kernel_outcome_is_unknown() -> Result
{
    let directory = tempfile::tempdir()?;
    for (phase, expected) in [("crash", Some(73)), ("recover", Some(0))] {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "subprocess_child_worker", "--nocapture"])
            .env("CHIO_CHILD_TEST_DIRECTORY", directory.path())
            .env("CHIO_CHILD_TEST_PHASE", phase)
            .status()?;
        assert_eq!(status.code(), expected);
    }
    Ok(())
}

#[tokio::test]
async fn subprocess_child_worker() -> Result {
    let Some(directory) = std::env::var_os("CHIO_CHILD_TEST_DIRECTORY") else {
        return Ok(());
    };
    let directory = std::path::PathBuf::from(directory);
    let crash = std::env::var("CHIO_CHILD_TEST_PHASE")? == "crash";
    let holder = Arc::new(OnceLock::new());
    let kernel = support::kernel(
        &directory,
        Box::new(CrashServer {
            registry: holder.clone(),
            crash,
        }),
    )?;
    let runtime = ProcessRuntime::open(directory.join("process.db"), kernel.clone())?;
    if crash {
        support::root(&runtime, &kernel, 1)?;
        provision(&runtime.registry(), &POOL)?;
    }
    holder
        .set(runtime.registry())
        .map_err(|_| "already initialized")?;
    let request = runtime.tool_request("root", "spawn", "tools", "append", json!({"task": 1}))?;
    let response = runtime.invoke("root", "spawn", &request).await?;
    assert!(!crash);
    assert_eq!(response.verdict, Verdict::Deny);
    assert!(response.output.is_none());
    assert_eq!(
        response.reason.as_deref(),
        Some("dispatch outcome is unknown after recovery")
    );
    assert!(response
        .receipt
        .verify_signature(&support::receipt_key().public_key())?);
    assert_eq!(runtime.registry().child_work()?.len(), 1);
    assert_eq!(runtime.process("root")?.tree_calls, 1);
    assert_eq!(runtime.process("dyn_1")?.parent_id.as_deref(), Some("root"));
    Ok(())
}

/// Admit one tool call per key and return the kernel contexts in order.
async fn admitted(
    runtime: &ProcessRuntime,
    contexts: &Arc<Mutex<Vec<ToolInvocationContext>>>,
    keys: &[&str],
) -> Result<Vec<ToolInvocationContext>> {
    for key in keys {
        let request = runtime.tool_request("root", key, "tools", "append", Value::Null)?;
        assert_eq!(
            runtime.invoke("root", key, &request).await?.verdict,
            Verdict::Allow
        );
    }
    Ok(contexts.lock().map_err(|_| "poisoned")?.clone())
}

fn subject_id(seed: u8) -> Result<String> {
    Ok(support::subject_signer(seed).public_key()?.id().to_hex())
}

#[tokio::test]
async fn a_process_without_an_installed_signer_refuses_by_name() -> Result {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("process.db");
    let contexts = Arc::new(Mutex::new(Vec::new()));
    let kernel = support::kernel(directory.path(), Box::new(Probe(contexts.clone())))?;
    let runtime = ProcessRuntime::open(&path, kernel.clone())?;
    support::root(&runtime, &kernel, 20)?;
    provision(&runtime.registry(), &POOL)?;
    let captured = admitted(&runtime, &contexts, &["first"]).await?;

    // The journal binds root's key id, but this host installed no seed file.
    let bare = ProcessRegistry::open(&path, &kernel)?;
    let refused = bare.with_process_signer("root", |_, _| ());
    assert!(matches!(&refused, Err(ProcessError::SignerMissing(id)) if id == "root"));
    assert!(refused
        .err()
        .ok_or("signer was not refused")?
        .to_string()
        .starts_with("PROCESS_SIGNER_MISSING:"));
    assert!(matches!(
        submit(&bare, &captured[0], &Value::Null),
        Err(ProcessError::SignerMissing(id)) if id == "root"
    ));
    assert!(matches!(
        bare.prepare_invocation("root", "op", &"a".repeat(64), |_, _| Ok(Value::Null)),
        Err(ProcessError::SignerMissing(id)) if id == "root"
    ));
    assert!(bare.child_work()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn the_process_journal_stores_key_ids_and_no_secret_material() -> Result {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("process.db");
    let contexts = Arc::new(Mutex::new(Vec::new()));
    let kernel = support::kernel(directory.path(), Box::new(Probe(contexts.clone())))?;
    let runtime = ProcessRuntime::open(&path, kernel.clone())?;
    support::root(&runtime, &kernel, 20)?;
    let registry = runtime.registry();
    provision(&registry, &POOL)?;
    let captured = admitted(&runtime, &contexts, &["a", "b"]).await?;
    submit(&registry, &captured[0], &Value::Null)?;
    submit(&registry, &captured[1], &Value::Null)?;

    let db = rusqlite::Connection::open(&path)?;
    let columns = |table: &str| -> Result<Vec<String>> {
        let mut statement = db.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
        let names = statement
            .query_map([table], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(names)
    };
    assert_eq!(
        columns("process_delegation_keys")?,
        ["process_id", "key_id"]
    );
    assert_eq!(
        columns("process_spawn_pool_used")?,
        ["key_id", "template", "request_id"]
    );
    let mut statement =
        db.prepare("SELECT process_id, key_id FROM process_delegation_keys ORDER BY process_id")?;
    let bound = statement
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<(String, String)>>>()?;
    assert_eq!(
        bound,
        [
            ("dyn_1".to_owned(), subject_id(POOL[0])?),
            ("dyn_2".to_owned(), subject_id(POOL[1])?),
            (
                "root".to_owned(),
                support::parent_key().public_key().id().to_hex()
            ),
        ]
    );

    // No stored value in any table holds a provisioned seed, raw or encoded.
    let mut secrets = Vec::new();
    for seed in std::iter::once(32u8).chain(POOL) {
        let key = Keypair::from_seed(&[seed; 32]);
        secrets.push(vec![seed; 32]);
        secrets.push(key.seed_hex().into_bytes());
        secrets.push(key.seed_hex().to_uppercase().into_bytes());
    }
    let mut tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
    let tables = tables
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert!(tables.contains(&"process_delegation_keys".to_owned()));
    let mut scanned = 0usize;
    for table in tables {
        let mut rows = db.prepare(&format!("SELECT * FROM \"{table}\""))?;
        let width = rows.column_count();
        let mut cursor = rows.query([])?;
        while let Some(row) = cursor.next()? {
            for index in 0..width {
                let bytes = match row.get_ref(index)? {
                    rusqlite::types::ValueRef::Text(bytes)
                    | rusqlite::types::ValueRef::Blob(bytes) => bytes,
                    _ => continue,
                };
                scanned += 1;
                for secret in &secrets {
                    assert!(
                        !bytes.windows(secret.len()).any(|window| window == secret),
                        "table {table} column {index} holds seed material"
                    );
                }
            }
        }
    }
    assert!(scanned > 0);
    Ok(())
}

#[tokio::test]
async fn an_exhausted_spawn_pool_refuses_by_name_and_never_recycles() -> Result {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("process.db");
    let contexts = Arc::new(Mutex::new(Vec::new()));
    let kernel = support::kernel(directory.path(), Box::new(Probe(contexts.clone())))?;
    let runtime = ProcessRuntime::open(&path, kernel.clone())?;
    support::root(&runtime, &kernel, 20)?;
    let registry = runtime.registry();
    provision(&registry, &POOL[..1])?;
    let captured = admitted(&runtime, &contexts, &["a", "b"]).await?;
    assert_eq!(
        submit(&registry, &captured[0], &Value::Null)?.process,
        "dyn_1"
    );

    let exhausted = submit(&registry, &captured[1], &Value::Null);
    assert!(matches!(&exhausted, Err(ProcessError::PoolExhausted(t)) if t == "read"));
    assert!(exhausted
        .err()
        .ok_or("pool was not exhausted")?
        .to_string()
        .starts_with("SPAWN_IDENTITY_POOL_EXHAUSTED:"));
    assert_eq!(registry.child_work()?.len(), 1);
    // A retry of the admitted request returns its child and consumes nothing.
    assert_eq!(
        submit(&registry, &captured[0], &Value::Null)?.process,
        "dyn_1"
    );
    // A template with no pool is exhausted from the start.
    assert!(matches!(
        registry.submit_child(
            ChildSubmission {
                context: &captured[1],
                template: "unpooled",
                input: &Value::Null,
                budget_share_bps: 1000,
                max_submissions: 128,
                capability_keys: Some(&support::capability_keys()?),
            },
            |_, _, _| Err(ProcessError::Invalid("issuance must not run")),
        ),
        Err(ProcessError::PoolExhausted(t)) if t == "unpooled"
    ));
    Ok(())
}

#[tokio::test]
async fn a_restarted_host_cannot_reissue_a_consumed_identity() -> Result {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("process.db");
    let contexts = Arc::new(Mutex::new(Vec::new()));
    let kernel = support::kernel(directory.path(), Box::new(Probe(contexts.clone())))?;
    let runtime = ProcessRuntime::open(&path, kernel.clone())?;
    support::root(&runtime, &kernel, 20)?;
    let pool = &POOL[..2];
    let first_host = runtime.registry();
    provision(&first_host, pool)?;
    let captured = admitted(&runtime, &contexts, &["a", "b", "c"]).await?;
    let subject =
        |id: &str| -> Result<String> { Ok(runtime.process(id)?.capability.subject.to_hex()) };
    let first = submit(&first_host, &captured[0], &Value::Null)?.process;
    assert_eq!(subject(&first)?, subject_id(pool[0])?);

    // A restarted host installs the same seed files and skips the consumed one.
    let restarted = ProcessRegistry::open(&path, &kernel)?;
    provision(&restarted, pool)?;
    let second = submit(&restarted, &captured[1], &Value::Null)?.process;
    assert_eq!(subject(&second)?, subject_id(pool[1])?);

    // A host offering only the consumed file cannot reissue it.
    let narrowed = ProcessRegistry::open(&path, &kernel)?;
    provision(&narrowed, &pool[..1])?;
    assert!(matches!(
        submit(&narrowed, &captured[2], &Value::Null),
        Err(ProcessError::PoolExhausted(t)) if t == "read"
    ));
    assert!(matches!(
        submit(&restarted, &captured[2], &Value::Null),
        Err(ProcessError::PoolExhausted(t)) if t == "read"
    ));
    let db = rusqlite::Connection::open(&path)?;
    let mut statement = db.prepare("SELECT key_id FROM process_spawn_pool_used ORDER BY key_id")?;
    let mut used = statement
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut expected = vec![subject_id(pool[0])?, subject_id(pool[1])?];
    used.sort();
    expected.sort();
    assert_eq!(used, expected);
    Ok(())
}
