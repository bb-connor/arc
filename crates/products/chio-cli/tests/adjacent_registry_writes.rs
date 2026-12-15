#![cfg(target_os = "linux")]

//! The shipped local CLI writers share the registry file lock with HTTP and
//! other processes. A refused overlap leaves bytes and single-use state intact.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Output};

use chio_control_plane::passport_verifier::VerifierPolicyRegistry;
use chio_core::crypto::AuthorityRole;
use chio_credentials::{PassportVerifierPolicy, SignedPassportVerifierPolicy};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn run(args: &[&str]) -> TestResult<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_chio"))
        .args(args)
        .output()?)
}

fn text(path: &Path) -> TestResult<&str> {
    path.to_str().ok_or_else(|| "non-UTF8 test path".into())
}

fn successful(output: &Output) {
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn busy(output: &Output) {
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("being written by another writer"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "a refused write published an outcome"
    );
}

/// A different process's lock descriptor excludes all shipped local writers.
fn hold(path: &Path) -> TestResult<File> {
    let name = path
        .file_name()
        .ok_or("registry has no filename")?
        .to_string_lossy();
    let lock = path.with_file_name(format!(".{name}.lock"));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)?;
    Ok(file)
}

fn policy(id: &str) -> TestResult<SignedPassportVerifierPolicy> {
    let now = chio_test_support::clock::unix_seconds();
    Ok(chio_credentials::create_signed_passport_verifier_policy(
        &chio_control_plane::test_keys::role_signer(41, AuthorityRole::Subject),
        id,
        "verifier",
        now,
        now + 3_600,
        PassportVerifierPolicy::default(),
    )?)
}

#[test]
fn local_policy_create_upsert_and_delete_observe_cross_process_busy_then_progress() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("policies.json");
    let input = directory.path().join("unrelated.json");
    let raw = directory.path().join("policy.yaml");
    let output = directory.path().join("created.json");
    let seed = directory.path().join("verifier.seed");
    let removed = policy("removed")?;
    let unrelated = policy("unrelated")?;
    let mut registry = VerifierPolicyRegistry::default();
    registry.policies.insert("removed".to_string(), removed);
    fs::write(&path, serde_json::to_vec(&registry)?)?;
    fs::write(&input, serde_json::to_vec(&unrelated)?)?;
    fs::write(
        &raw,
        yaml_serde::to_string(&PassportVerifierPolicy::default())?,
    )?;
    let create = [
        "--json",
        "passport",
        "policy",
        "create",
        "--policy-id",
        "created",
        "--verifier",
        "verifier",
        "--policy",
        text(&raw)?,
        "--output",
        text(&output)?,
        "--signing-seed-file",
        text(&seed)?,
        "--expires-at",
        "1900000000",
        "--verifier-policies-file",
        text(&path)?,
    ];
    let upsert = [
        "--json",
        "passport",
        "policy",
        "upsert",
        "--input",
        text(&input)?,
        "--verifier-policies-file",
        text(&path)?,
    ];
    let delete = [
        "--json",
        "passport",
        "policy",
        "delete",
        "--policy-id",
        "removed",
        "--verifier-policies-file",
        text(&path)?,
    ];
    let before = fs::read(&path)?;
    let held = hold(&path)?;
    busy(&run(&create)?);
    busy(&run(&upsert)?);
    busy(&run(&delete)?);
    assert_eq!(fs::read(&path)?, before);
    drop(held);
    successful(&run(&create)?);
    successful(&run(&delete)?);
    successful(&run(&upsert)?);
    let reopened = VerifierPolicyRegistry::load(&path)?;
    assert!(reopened.get("removed").is_none());
    assert_eq!(reopened.get("unrelated"), Some(&unrelated));
    assert!(reopened.get("created").is_some());
    Ok(())
}
