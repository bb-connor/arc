//! Attest actual supervised worker effects, then check offline verification
//! refuses the run's execution nonce custody by name.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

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

/// The swarm fixture provisions the kernel's role-keyed public pins the
/// verifiers take as `<root>/keys/kernel-keys.json`, and the host key flags
/// every host command takes as the JSON argv `host-args.json`.
fn kernel_keys(root: &Path) -> std::path::PathBuf {
    root.join("keys")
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
