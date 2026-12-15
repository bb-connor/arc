//! Export actual supervised worker effects, then reject re-signed semantic substitutions.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use chio_control_plane::{load_role_seed, SeedBinding};
use chio_core::{
    crypto::{canonical_json_bytes, sha256_hex, AuthorityRole, DisjointRoleKeys, RoleSigner},
    receipt::{body::ChioReceipt, decision::ToolCallAction},
};
use serde_json::{json, Value};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn process(args: &[&str]) -> Result<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_chio"))
        .arg("--json")
        .arg("process")
        .args(args)
        .output()?)
}

fn success(output: Output) -> Result<Value> {
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// The swarm fixture provisions the kernel's role seed files under
/// `<root>/keys` (`<role>.seed`, from `chio key generate --role <role>`), the
/// role-keyed public pins the verifiers take as `kernel-keys.json`, and the
/// host key flags every host command takes as the JSON argv `host-args.json`.
fn kernel_keys(root: &Path) -> std::path::PathBuf {
    root.join("keys")
}

fn kernel_signer(root: &Path, role: AuthorityRole) -> Result<RoleSigner> {
    let name = match role {
        AuthorityRole::Receipt => "receipt.seed",
        AuthorityRole::Checkpoint => "checkpoint.seed",
        _ => return Err("the fixture provisions no other kernel role".into()),
    };
    Ok(
        load_role_seed(&kernel_keys(root).join(name), SeedBinding::Role(role))?
            .role_signer(role)?,
    )
}

fn verify_run(artifact: &Path, root: &Path, runtime: &str) -> Result<Output> {
    let keys = kernel_keys(root).join("kernel-keys.json");
    process(&[
        "verify-run",
        "--artifact",
        artifact.to_str().ok_or("artifact path")?,
        "--trusted-kernel-keys-file",
        keys.to_str().ok_or("key path")?,
        "--runtime-id",
        runtime,
    ])
}

/// Run the supervised swarm fixture and attest its completed run.
fn attested_run(root: &Path) -> Result<(std::path::PathBuf, String)> {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let output = Command::new("python3")
        .args(["-c", "import sys; from pathlib import Path; import swarm; swarm.exercise(sys.argv[1], Path(sys.argv[2]), supervisor_only=True)"])
        .arg(env!("CARGO_BIN_EXE_chio"))
        .arg(&root)
        .env("PYTHONPATH", std::env::join_paths([
            repository.join("sdks/python/chio-process/src"),
            repository.join("crates/products/chio-cli/tests/process_host"),
        ])?)
        .output()?;
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let state = root.join("state");
    let plan = state.join("reference-run-plan.json");
    let artifact = root.join("completed.json");
    let host_args: Vec<String> =
        serde_json::from_slice(&std::fs::read(kernel_keys(root).join("host-args.json"))?)?;
    let mut args = vec![
        "attest-run",
        "--state",
        state.to_str().ok_or("state path")?,
        "--plan",
        plan.to_str().ok_or("plan path")?,
        "--out",
        artifact.to_str().ok_or("artifact path")?,
    ];
    args.extend(host_args.iter().map(String::as_str));
    let summary = success(process(&args)?)?;
    let runtime = summary["runtime_id"]
        .as_str()
        .ok_or("runtime ID")?
        .to_owned();
    Ok((artifact, runtime))
}

fn private_root() -> Result<(tempfile::TempDir, std::path::PathBuf)> {
    let directory = tempfile::tempdir()?;
    let root = directory.path().canonicalize()?;
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
    Ok((directory, root))
}

#[test]
fn offline_run_verification_refuses_nonce_custody_by_name() -> Result {
    let (_directory, root) = private_root()?;
    let (artifact, runtime) = attested_run(&root)?;
    let refused = verify_run(&artifact, &root, &runtime)?;
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains(
            "PROCESS_NONCE_EVIDENCE_OFFLINE_UNVERIFIABLE: offline verification cannot check execution nonce custody"
        ),
        "{stderr}"
    );
    Ok(())
}

#[test]
#[ignore = "KNOWN GAP PROCESS_NONCE_EVIDENCE_OFFLINE_UNVERIFIABLE: offline verify-run cannot check execution nonce custody"]
fn completed_run_binds_actual_worker_results_and_rejects_semantic_substitutions() -> Result {
    let (_directory, root) = private_root()?;
    let (artifact, runtime) = attested_run(&root)?;
    let runtime = runtime.as_str();
    let verify = |path: &Path, runtime: &str| verify_run(path, &root, runtime);
    let report = success(verify(&artifact, runtime)?)?;
    assert_eq!(report["verified_workers"], json!(["alice", "bob"]));
    assert_eq!(report["captured_invocations"], 2);
    assert_eq!(report["m5_acceptance_complete"], false);
    for check in ["execution_nonces", "receipt_log_inclusion"] {
        assert!(report["checks"]
            .as_array()
            .ok_or("checks")?
            .contains(&json!(check)));
        assert!(!report["unchecked"]
            .as_array()
            .ok_or("unchecked")?
            .contains(&json!(check)));
    }
    assert!(!verify(&artifact, "another-runtime")?.status.success());
    let original: ChioReceipt = serde_json::from_slice(&std::fs::read(&artifact)?)?;
    for worker in ["alice", "bob"] {
        assert!(
            original.action.parameters["results"][worker]["response"]["execution_nonce_json"]
                .is_string(),
            "the reference worker must retain its original execution nonce"
        );
    }
    let signer = kernel_signer(&root, AuthorityRole::Receipt)?;
    assert_eq!(signer.public_key()?.id(), original.signer);
    let checkpoint_signer = kernel_signer(&root, AuthorityRole::Checkpoint)?;
    // This proof and checkpoint really verify, but for a receipt from another
    // runtime. An outer signature must not make them evidence for this call.
    let tool_receipt: ChioReceipt = serde_json::from_str(
        original.action.parameters["results"]["alice"]["response"]["receipt_json"]
            .as_str()
            .ok_or("tool receipt")?,
    )?;
    let mut foreign_body = tool_receipt.body();
    foreign_body.id.clear();
    foreign_body.metadata.as_mut().ok_or("metadata")?["chio_process"]["runtime_id"] =
        json!("another-runtime");
    let foreign = ChioReceipt::sign(foreign_body, &signer)?;
    let foreign_bytes = canonical_json_bytes(&foreign)?;
    let tree = chio_core::merkle::MerkleTree::from_leaves(std::slice::from_ref(&foreign_bytes))?;
    let checkpoint = chio_kernel_core::evidence_verify::build_checkpoint_with_previous_at(
        1,
        1,
        1,
        std::slice::from_ref(&foreign_bytes),
        chio_kernel_core::evidence_verify::CheckpointSigningContext {
            signer: chio_kernel_core::evidence_verify::CheckpointSigner::new(&checkpoint_signer)?,
            issued_at: chio_security_types::clock::UnixMillis::from_secs(original.timestamp)?,
        },
        None,
        &[],
    )?;
    chio_kernel_core::evidence_verify::validate_checkpoint(
        &checkpoint,
        &DisjointRoleKeys::from_pins([(
            AuthorityRole::Checkpoint,
            checkpoint_signer.public_key()?,
        )])?,
    )?;
    let proof = chio_kernel_core::evidence_verify::build_inclusion_proof(&tree, 0, 1, 1)?;
    assert!(proof.verify(&foreign_bytes, &checkpoint.body.merkle_root));
    let foreign_log = json!({"checkpoint": checkpoint, "inclusion": proof});
    let mut extra_nonce: Value = serde_json::from_str(
        original.action.parameters["results"]["alice"]["response"]["execution_nonce_json"]
            .as_str()
            .ok_or("nonce JSON")?,
    )?;
    extra_nonce["nonce"]["unrecognized_authority"] = json!(true);
    let retained_episode = original.action.parameters["results"]["alice"]["custody"]["history"]
        .as_array()
        .ok_or("custody history")?
        .iter()
        .position(|entry| entry["history"]["disposition"] == "retained_after_dispatch_commit")
        .ok_or("retained dispatch episode")?;
    let retained_pointer =
        format!("/results/alice/custody/history/{retained_episode}/history/disposition");
    let cases = [
        (
            "/schema",
            json!("chio.process.completed-fanout.v2"),
            "process host: run schema or pinned runtime differs",
        ),
        (
            "/schema",
            json!("chio.process.completed-fanout.v3"),
            "process host: run schema or pinned runtime differs",
        ),
        (
            "/results/alice/response/execution_nonce_json",
            json!(serde_json::to_string(&extra_nonce)?),
            "execution nonce fields",
        ),
        (
            "/results/alice/receipt_log",
            foreign_log,
            "receipt log inclusion",
        ),
        (
            "/results/alice/response/execution_nonce_json",
            original.action.parameters["results"]["bob"]["response"]["execution_nonce_json"]
                .clone(),
            "execution nonce differs",
        ),
        (
            "/results/alice/response/execution_nonce_json",
            Value::Null,
            "execution nonce differs",
        ),
        (
            "/results/alice/nonce/verified_at_unix_ms",
            json!(1),
            "issuance interval",
        ),
        (
            "/results/alice/receipt_log",
            Value::Null,
            "invalid type: null, expected struct Evidence",
        ),
        (
            "/results/alice/receipt_log",
            original.action.parameters["results"]["bob"]["receipt_log"].clone(),
            "receipt log inclusion",
        ),
        (
            "/results/alice/receipt_log/inclusion/leaf_index",
            json!(999),
            "receipt log inclusion",
        ),
        (
            "/results/alice/custody/terminal_receipt_id",
            json!("another-receipt"),
            "custody operation differs",
        ),
        (
            "/results/alice/custody/history",
            json!([]),
            "custody history is absent",
        ),
        (
            retained_pointer.as_str(),
            json!("released_before_dispatch"),
            "custody is not retained",
        ),
        (
            "/results/alice/custody/history/0/claim/intent/qualificationId",
            json!("substituted-authority-generation"),
            "claim commitment differs",
        ),
        (
            "/results/alice/custody/history/0/operation/version",
            json!(999),
            "claim commitment differs",
        ),
        (
            "/host_record/config/limits/max_calls",
            json!(9999),
            "host record differs",
        ),
        (
            "/aggregate/captured_invocations",
            json!(0),
            "aggregate usage",
        ),
        (
            "/aggregate/reserved_invocations",
            json!(1),
            "aggregate usage",
        ),
        (
            "/aggregate/owner_id",
            json!("another-owner"),
            "aggregate usage",
        ),
        (
            "/runner/workers/0/state",
            json!("running"),
            "worker did not complete",
        ),
        (
            "/runner/plan/workers/0/input/arguments",
            json!({"substituted": true}),
            "runner input differs",
        ),
        (
            "/results/alice/context/process_id",
            json!("bob"),
            "invocation context differs",
        ),
        (
            "/results/alice/response/output",
            json!({"kind":"value", "value":"forged"}),
            "output content hash",
        ),
    ];
    for (index, (pointer, replacement, reason)) in cases.into_iter().enumerate() {
        let mut body = original.body();
        *body
            .action
            .parameters
            .pointer_mut(pointer)
            .ok_or("missing mutation target")? = replacement;
        let value = body.action.parameters.clone();
        body.action = ToolCallAction::from_parameters(value.clone())?;
        body.content_hash = sha256_hex(&canonical_json_bytes(&value)?);
        body.id.clear();
        let signed = ChioReceipt::sign(body, &signer)?;
        assert!(signed.verify_signature(&signer.public_key()?)?);
        let path = root.join(format!("substitution-{index}.json"));
        std::fs::write(&path, canonical_json_bytes(&signed)?)?;
        let denied = verify(&path, runtime)?;
        assert!(!denied.status.success(), "accepted {pointer}");
        if pointer == "/schema" {
            assert_eq!(denied.status.code(), Some(1));
            assert!(denied.stdout.is_empty());
            let report: Value = serde_json::from_slice(&denied.stderr)?;
            assert_eq!(report["code"], "urn:chio:error:cli:other");
            assert_eq!(report["message"], reason);
        }
        assert!(
            String::from_utf8_lossy(&denied.stderr).contains(reason),
            "{pointer}: {}",
            String::from_utf8_lossy(&denied.stderr)
        );
    }
    let mut copied = original.body();
    copied.id.clear();
    copied.action.parameters["results"]["alice"]["nonce"] =
        original.action.parameters["results"]["bob"]["nonce"].clone();
    copied.action.parameters["results"]["alice"]["response"]["execution_nonce_json"] =
        original.action.parameters["results"]["bob"]["response"]["execution_nonce_json"].clone();
    copied.content_hash = sha256_hex(&canonical_json_bytes(&copied.action.parameters)?);
    copied.action = ToolCallAction::from_parameters(copied.action.parameters)?;
    let copied = ChioReceipt::sign(copied, &signer)?;
    let path = root.join("coherent-copied-nonce.json");
    std::fs::write(&path, canonical_json_bytes(&copied)?)?;
    let denied = verify(&path, runtime)?;
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("execution nonce differs"));
    // Unsigned payload edits also fail at the signature boundary.
    let mut altered: Value = serde_json::to_value(&original)?;
    altered["action"]["parameters"]["runtime_id"] = json!("tampered");
    let path = root.join("broken-signature.json");
    std::fs::write(&path, serde_json::to_vec(&altered)?)?;
    assert!(!verify(&path, runtime)?.status.success());
    Ok(())
}
