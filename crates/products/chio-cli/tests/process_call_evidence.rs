//! Observe real allowed and compensated calls without changing their outcome.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

#[path = "support/process_fixture.rs"]
mod process_fixture;

use chio_core::{
    crypto::{canonical_json_bytes, sha256_hex, AuthorityRole, Keypair, Signer},
    receipt::{body::ChioReceipt, decision::ToolCallAction},
};
use process_fixture::{host_args, kernel_keys_file, kernel_signer};
use serde_json::{json, Value};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn success(output: Output) -> Result<Value> {
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// Run the shared-family swarm fixture; returns its runtime id.
fn shared_family(root: &Path) -> Result<String> {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let output = Command::new("python3")
        .args(["-c", "import sys,json; from pathlib import Path; import swarm_shared_family; print(json.dumps(swarm_shared_family.exercise(sys.argv[1],Path(sys.argv[2]))))"])
        .arg(env!("CARGO_BIN_EXE_chio")).arg(&root)
        .env("PYTHONPATH", std::env::join_paths([
            repository.join("sdks/python/chio-process/src"),
            repository.join("crates/products/chio-cli/tests/process_host"),
        ])?).output()?;
    let fixture = success(output)?;
    Ok(fixture["bootstrap"]["action"]["parameters"]["runtime_id"]
        .as_str()
        .ok_or("runtime")?
        .to_owned())
}

fn private_root() -> Result<(tempfile::TempDir, std::path::PathBuf)> {
    let directory = tempfile::tempdir()?;
    let root = directory.path().canonicalize()?;
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
    Ok((directory, root))
}

/// Attest the call the fixture recorded in `folder`.
fn attest_call(root: &Path, folder: &Path) -> Result<std::path::PathBuf> {
    let artifact = folder.join("observed.json");
    success(
        Command::new(env!("CARGO_BIN_EXE_chio"))
            .args(["process", "attest-call", "--state"])
            .arg(root.join("state"))
            .arg("--request")
            .arg(folder.join("request.json"))
            .arg("--context")
            .arg(folder.join("context.json"))
            .arg("--response")
            .arg(folder.join("response.json"))
            .arg("--out")
            .arg(&artifact)
            .args(host_args(root)?)
            .output()?,
    )?;
    Ok(artifact)
}

fn verify_call(artifact: &Path, runtime: &str, folder: &Path, keys: &Path) -> Result<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_chio"))
        .args(["--json", "process", "verify-call", "--artifact"])
        .arg(artifact)
        .arg("--trusted-kernel-keys-file")
        .arg(keys)
        .arg("--runtime-id")
        .arg(runtime)
        .arg("--request")
        .arg(folder.join("request.json"))
        .arg("--context")
        .arg(folder.join("context.json"))
        .output()?)
}

#[test]
fn offline_call_verification_refuses_nonce_custody_by_name() -> Result {
    let (_directory, root) = private_root()?;
    let runtime = shared_family(&root)?;
    let mut refused = 0;
    for name in ["alice", "bob", "carol", "dave"] {
        let folder = root.join(name);
        let artifact = attest_call(&root, &folder)?;
        let original: ChioReceipt = serde_json::from_slice(&std::fs::read(&artifact)?)?;
        if original.action.parameters["nonce"].is_null() {
            continue;
        }
        let output = verify_call(&artifact, &runtime, &folder, &kernel_keys_file(&root))?;
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(
                "PROCESS_NONCE_EVIDENCE_OFFLINE_UNVERIFIABLE: offline verification cannot check execution nonce custody"
            ),
            "{stderr}"
        );
        refused += 1;
    }
    assert!(
        refused > 0,
        "the fixture recorded no call with nonce custody"
    );
    Ok(())
}

#[test]
#[ignore = "offline nonce-custody verification needs the verify-only Dispatch nonce check (known gap)"]
fn retained_calls_bind_real_outcomes_and_reject_resigned_substitutions() -> Result {
    let (_directory, root) = private_root()?;
    let runtime = shared_family(&root)?;
    let runtime = runtime.as_str();
    let key = kernel_keys_file(&root);
    let signer = kernel_signer(&root, AuthorityRole::Receipt)?;
    let verify = |artifact: &Path, runtime: &str, folder: &Path, key: &Path| {
        verify_call(artifact, runtime, folder, key)
    };
    // A well-formed kernel keys file naming keys the host never used.
    let wrong_key = root.join("wrong-kernel-keys.json");
    std::fs::write(
        &wrong_key,
        serde_json::to_vec(&json!({
            "receipt": Keypair::from_seed(&[91; 32]).public_key().to_text(),
            "capability": Keypair::from_seed(&[92; 32]).public_key().to_text(),
        }))?,
    )?;
    let mut counts = [0; 2];
    for name in ["alice", "bob", "carol", "dave"] {
        let folder = root.join(name);
        let artifact = attest_call(&root, &folder)?;
        let report = success(verify(&artifact, runtime, &folder, &key)?)?;
        assert_eq!(report["m5_acceptance_complete"], false);
        for check in ["execution_nonces", "receipt_log_inclusion"] {
            assert!(report["checks"]
                .as_array()
                .ok_or("checks")?
                .contains(&json!(check)));
        }
        let original: ChioReceipt = serde_json::from_slice(&std::fs::read(&artifact)?)?;
        let state = original.action.parameters["operation"]["state"]
            .as_str()
            .ok_or("operation state")?;
        match state {
            "completed" => counts[0] += 1,
            "compensated_before_dispatch" => counts[1] += 1,
            _ => return Err(format!("unexpected operation state: {state}").into()),
        }
        assert!(!verify(&artifact, "another-runtime", &folder, &key)?
            .status
            .success());
        assert!(!verify(&artifact, runtime, &folder, &wrong_key)?
            .status
            .success());
        let other = if name == "alice" {
            root.join("bob")
        } else {
            root.join("alice")
        };
        assert!(!verify(&artifact, runtime, &other, &key)?.status.success());
        let mut cases = vec![
            ("/schema", json!("chio.process.call-observation.v2")),
            ("/schema", json!("chio.process.call-observation.v3")),
            ("/receipt_log", Value::Null),
            ("/receipt_log/inclusion/receipt_seq", json!(999)),
            ("/runtime_id", json!("another-runtime")),
            ("/request/arguments", json!({"substituted": true})),
            ("/context/process_id", json!("another-worker")),
            (
                "/operation/binding/capability_id",
                json!("another-capability"),
            ),
            ("/operation/dispatch_state", json!("not_committed")),
            ("/operation/state", json!("awaiting_caller_report")),
        ];
        let has_nonce = !original.action.parameters["nonce"].is_null();
        assert_eq!(
            has_nonce,
            !original.action.parameters["operation"]["execution_nonce_issuance_digest"].is_null()
        );
        if has_nonce {
            cases.extend([
                ("/nonce", Value::Null),
                ("/response/execution_nonce_json", Value::Null),
                ("/operation/execution_nonce_issuance_digest", Value::Null),
            ]);
        }
        let retained_pointer;
        if state == "completed" {
            let retained = original.action.parameters["operation"]["history"]
                .as_array()
                .ok_or("history")?
                .iter()
                .position(|entry| {
                    entry["history"]["disposition"] == "retained_after_dispatch_commit"
                })
                .ok_or("retained episode")?;
            retained_pointer = format!("/operation/history/{retained}/history/disposition");
            cases.extend([
                ("/operation/version", json!(999)),
                ("/operation", Value::Null),
                ("/operation/terminal_replay", Value::Null),
                ("/operation/dispatch_commit", Value::Null),
                ("/operation/history", json!([])),
                (retained_pointer.as_str(), json!("released_before_dispatch")),
                (
                    "/operation/history/0/claim/intent/qualificationId",
                    json!("another-generation"),
                ),
            ]);
        }
        if has_nonce {
            // Stripping both copies cannot conceal an issuance retained by the
            // original operation, including a denial before executable capture.
            let mut body = original.body();
            body.action.parameters["nonce"] = Value::Null;
            body.action.parameters["response"]["execution_nonce_json"] = Value::Null;
            let parameters = body.action.parameters.clone();
            body.action = ToolCallAction::from_parameters(parameters.clone())?;
            body.content_hash = sha256_hex(&canonical_json_bytes(&parameters)?);
            body.id.clear();
            let signed = ChioReceipt::sign(body, &signer)?;
            let path = folder.join("stripped-nonce-custody.json");
            std::fs::write(&path, canonical_json_bytes(&signed)?)?;
            let rejected = verify(&path, runtime, &folder, &key)?;
            assert!(
                !rejected.status.success(),
                "accepted stripped {name} nonce custody"
            );
        }
        for (index, (pointer, value)) in cases.into_iter().enumerate() {
            let mut body = original.body();
            *body
                .action
                .parameters
                .pointer_mut(pointer)
                .ok_or("mutation target")? = value;
            let parameters = body.action.parameters.clone();
            body.action = ToolCallAction::from_parameters(parameters.clone())?;
            body.content_hash = sha256_hex(&canonical_json_bytes(&parameters)?);
            body.id.clear();
            let signed = ChioReceipt::sign(body, &signer)?;
            assert!(signed.verify_signature(&signer.public_key()?)?);
            let path = folder.join(format!("substitution-{index}.json"));
            std::fs::write(&path, canonical_json_bytes(&signed)?)?;
            let rejected = verify(&path, runtime, &folder, &key)?;
            assert!(!rejected.status.success(), "accepted {name} {pointer}");
            if pointer == "/schema" {
                assert_eq!(rejected.status.code(), Some(1));
                assert!(rejected.stdout.is_empty());
                let report: Value = serde_json::from_slice(&rejected.stderr)?;
                assert_eq!(report["code"], "urn:chio:error:cli:other");
                assert_eq!(
                    report["message"],
                    "process host: call schema, runtime pin or signed payload differs"
                );
            }
        }
        let mut unsigned = serde_json::to_value(&original)?;
        unsigned["action"]["parameters"]["operation"]["private_request"] = json!({});
        let path = folder.join("unsigned-change.json");
        std::fs::write(&path, serde_json::to_vec(&unsigned)?)?;
        assert!(!verify(&path, runtime, &folder, &key)?.status.success());
    }
    assert_eq!(counts, [2, 2]);
    Ok(())
}
