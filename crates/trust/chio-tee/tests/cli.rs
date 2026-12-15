#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::Write;
use std::process::{Command, Stdio};

use chio_core::canonical::canonical_json_string;
use chio_core::capability::{
    scope::ChioScope,
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core::crypto::{sha256_hex, AuthorityRole, DisjointRoleKeys, KeyId, Keypair, RoleSigner};
use chio_core::message::AgentMessage;
use chio_core::receipt::{
    body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
    kinds::TrustLevel,
};
use chio_tee::{parse_frame, verify_tenant_sig, Observation, Verdict};

/// Deterministic tenant seed so the test can re-derive the public key and
/// verify the emitted `tenant_sig`.
const TENANT_SEED: [u8; 32] = [0x11; 32];

/// Deterministic key for the capability and receipt fixtures, distinct from
/// the tenant's capture key.
fn fixture_keypair() -> Keypair {
    Keypair::from_seed(&[0x22; 32])
}

fn role_signer(kp: &Keypair, role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, std::sync::Arc::new(kp.clone()))
}

fn tenant_key_id() -> KeyId {
    Keypair::from_seed(&TENANT_SEED).public_key().id()
}

/// Write the tenant's owner-only `chio-seed.v1 capture_frame` file.
fn write_tenant_seed_file(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::OpenOptionsExt;
    let path = dir.join("tenant-capture.seed");
    let mut line = String::from("chio-seed.v1 capture_frame ");
    for byte in TENANT_SEED {
        line.push_str(&format!("{byte:02x}"));
    }
    line.push('\n');
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .expect("create tenant seed file");
    file.write_all(line.as_bytes())
        .expect("write tenant seed file");
    path
}

/// Parse and verify every capture line under the independently pinned tenant.
fn verified_frames(body: &str) -> Vec<chio_tee::VerifiedFrame> {
    let pinned = Keypair::from_seed(&TENANT_SEED).public_key();
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::CaptureFrame, pinned)])
        .expect("pin tenant capture key");
    body.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let frame = parse_frame(line.as_bytes()).expect("well-formed frame line");
            verify_tenant_sig(frame, tenant_key_id(), &keys).expect("frame verifies")
        })
        .collect()
}

/// A non-zero tenant at-rest key for the configured runs.
const TENANT_AT_REST_KEY: &str = "4444444444444444444444444444444444444444444444444444444444444444";

/// `chio-tee run` with a configured tenant: capture seed, key id, tenant id
/// and at-rest key. `envs` override or add variables.
fn tenant_command(
    runtime_dir: &std::path::Path,
    seed_file: &std::path::Path,
    key_id: &str,
    envs: &[(&str, &str)],
) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_chio-tee"));
    command
        .arg("run")
        .env("CHIO_TEE_RUNTIME_DIR", runtime_dir)
        .env("CHIO_TEE_TENANT_KEY_FILE", seed_file)
        .env("CHIO_TEE_TENANT_KEY_ID", key_id)
        .env("CHIO_TEE_TENANT_ID", "tenant-cli-test")
        .env("CHIO_TEE_TENANT_AT_REST_KEY", TENANT_AT_REST_KEY)
        .env_remove("CHIO_TEE_BLOB_STORE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in envs {
        command.env(key, value);
    }
    command
}

/// Run `chio-tee run` with a configured tenant and the given stdin.
fn run_with_tenant(
    runtime_dir: &std::path::Path,
    seed_file: &std::path::Path,
    key_id: &str,
    envs: &[(&str, &str)],
    stdin_body: &str,
) -> std::process::Output {
    let mut child = tenant_command(runtime_dir, seed_file, key_id, envs)
        .spawn()
        .expect("spawn chio-tee run");
    child
        .stdin
        .take()
        .expect("stdin piped")
        .write_all(stdin_body.as_bytes())
        .expect("write observations");
    child.wait_with_output().expect("wait for chio-tee run")
}

fn capability(kp: &Keypair, id: &str) -> CapabilityToken {
    let body = CapabilityTokenBody {
        id: format!("cap-{id}"),
        issuer: kp.public_key().id(),
        subject: kp.public_key().id(),
        scope: ChioScope::default(),
        issued_at: 0,
        expires_at: u64::MAX,
        delegation_chain: Vec::new(),
        aggregate_invocation_budget: None,
    };
    CapabilityToken::sign(body, &role_signer(kp, AuthorityRole::Capability))
        .expect("sign capability")
}

fn observation(
    kp: &Keypair,
    id: &str,
    params: serde_json::Value,
    decision: Decision,
) -> Observation {
    let request = AgentMessage::ToolCallRequest {
        dpop_proof: None,
        id: id.to_string(),
        capability_token: Box::new(capability(kp, id)),
        server_id: "srv-1".to_string(),
        tool: "send_email".to_string(),
        params: Box::new(params.clone()),
        governed_intent: None,
        approval_token: None,
        approval_tokens: Vec::new(),
        threshold_approval_proposal: None,
        supplemental_authorization: None,
        execution_nonce: None,
    };
    let canonical = canonical_json_string(&params).expect("canonical params");
    let parameter_hash = sha256_hex(canonical.as_bytes());
    let action = ToolCallAction {
        parameters: params,
        parameter_hash: parameter_hash.clone(),
    };
    let body = ChioReceiptBody {
        id: format!("rcpt-{id}"),
        timestamp: 1_745_603_731,
        capability_id: format!("cap-{id}"),
        tool_server: "srv-1".to_string(),
        tool_name: "send_email".to_string(),
        action,
        decision: Some(decision),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash: parameter_hash,
        policy_hash: "0".repeat(64),
        evidence: Vec::new(),
        metadata: None,
        trust_level: TrustLevel::default(),
        tenant_id: None,
        signer: kp.public_key().id(),
        subject: Some(kp.public_key().id()),
    };
    let receipt =
        ChioReceipt::sign(body, &role_signer(kp, AuthorityRole::Receipt)).expect("sign receipt");
    Observation { request, receipt }
}

#[test]
fn help_exits_successfully_and_is_image_smoke_safe() {
    let binary = env!("CARGO_BIN_EXE_chio-tee");
    let output = Command::new(binary)
        .arg("--help")
        .output()
        .expect("run chio-tee binary");

    assert!(output.status.success(), "--help must be image-smoke safe");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Usage: chio-tee"),
        "stdout should include usage text: {stdout}"
    );
    assert!(
        !stdout.contains("not yet implemented") && !stdout.contains("skeleton"),
        "help text must not advertise a stub: {stdout}"
    );
}

#[test]
fn missing_command_fails_closed() {
    let binary = env!("CARGO_BIN_EXE_chio-tee");
    let output = Command::new(binary).output().expect("run chio-tee binary");
    assert!(
        !output.status.success(),
        "no command must fail closed (non-zero)"
    );
}

#[test]
fn run_without_runtime_dir_fails_closed() {
    let binary = env!("CARGO_BIN_EXE_chio-tee");
    let output = Command::new(binary)
        .arg("run")
        .env_remove("CHIO_TEE_RUNTIME_DIR")
        .stdin(Stdio::null())
        .output()
        .expect("run chio-tee binary");
    assert!(
        !output.status.success(),
        "run without a runtime dir must fail closed"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("CHIO_TEE_RUNTIME_DIR"),
        "stderr should name the missing var: {stderr}"
    );
}

#[test]
fn run_captures_signed_redacted_frames_end_to_end() {
    let dir = chio_test_support::private_tempdir().expect("tempdir");
    let seed_file = write_tenant_seed_file(dir.path());
    let kp = fixture_keypair();

    // Two observations: one allow carrying an email (must be redacted), one
    // deny carrying a secret-shaped token. Shadow mode records divergence
    // without blocking.
    let allow = observation(
        &kp,
        "evt-allow",
        serde_json::json!({"to": "alice@example.com", "body": "ping"}),
        Decision::Allow,
    );
    let deny = observation(
        &kp,
        "evt-deny",
        serde_json::json!({"authorization": "Bearer sk-live-0123456789abcdefABCDEF0123"}),
        Decision::Deny {
            reason: "policy".to_string(),
            guard: "egress.block".to_string(),
        },
    );

    let mut stdin_body = String::new();
    stdin_body.push_str(&serde_json::to_string(&allow).unwrap());
    stdin_body.push('\n');
    stdin_body.push_str(&serde_json::to_string(&deny).unwrap());
    stdin_body.push('\n');

    let output = run_with_tenant(
        dir.path(),
        &seed_file,
        &tenant_key_id().to_hex(),
        &[
            ("CHIO_TEE_MODE", "shadow"),
            ("CHIO_TEE_TENANT_ID", "tenant-cli-test"),
            ("CHIO_TEE_ID", "tee-cli-test"),
            ("CHIO_TEE_RUN_ID", "run-cli"),
        ],
        &stdin_body,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "shadow-mode run must succeed (never blocks): {stderr}"
    );
    assert!(
        stderr.contains("tee.mode_resolved mode=shadow"),
        "run should log the resolved mode: {stderr}"
    );

    // Read the capture file the runner wrote.
    let capture = dir.path().join("captures").join("run-cli.ndjson");
    let body = std::fs::read_to_string(&capture).expect("capture file exists");
    let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 2, "two observations => two frames");

    // No plaintext secret material may appear anywhere in the capture stream.
    assert!(
        !body.contains("alice@example.com"),
        "email must be redacted out of the capture stream"
    );
    assert!(
        !body.contains("sk-live-0123456789abcdefABCDEF0123"),
        "secret token must be redacted out of the capture stream"
    );

    let mut verdicts = Vec::new();
    for verified in verified_frames(&body) {
        // Each frame is structurally valid and verifies under the tenant key.
        let frame = verified.frame();
        assert_eq!(frame.tee_id, "tee-cli-test");
        assert_eq!(frame.redaction_pass_id, chio_tee::DEFAULT_REDACTION_PASS_ID);
        verdicts.push((frame.verdict, frame.would_have_blocked));
    }

    // Shadow mode: allow => no block, deny => would_have_blocked true.
    assert!(verdicts.contains(&(Verdict::Allow, false)));
    assert!(verdicts.contains(&(Verdict::Deny, true)));
}

#[test]
fn run_capture_feeds_the_replay_bless_consumer_shape() {
    // The capture file produced by the runner must be consumable by the same
    // NDJSON frame iterator `chio replay --bless` uses: one serde-decodable
    // Frame per non-blank line, validating + verifying under the tenant key.
    // We assert that contract here without depending on the CLI crate.
    let dir = chio_test_support::private_tempdir().expect("tempdir");
    let seed_file = write_tenant_seed_file(dir.path());
    let kp = fixture_keypair();
    let obs = observation(
        &kp,
        "evt-bless",
        serde_json::json!({"q": "select 1"}),
        Decision::Allow,
    );

    let output = run_with_tenant(
        dir.path(),
        &seed_file,
        &tenant_key_id().to_hex(),
        &[
            ("CHIO_TEE_MODE", "verdict-only"),
            ("CHIO_TEE_RUN_ID", "run-bless"),
        ],
        &format!("{}\n", serde_json::to_string(&obs).unwrap()),
    );
    assert!(output.status.success());

    let capture = dir.path().join("captures").join("run-bless.ndjson");
    let body = std::fs::read_to_string(&capture).expect("capture exists");
    let mut count = 0u32;
    for verified in verified_frames(&body) {
        // verdict-only never sets would_have_blocked.
        assert!(!verified.frame().would_have_blocked);
        count += 1;
    }
    assert_eq!(count, 1);
}

#[test]
fn tenant_generate_and_inline_seed_are_refused() {
    let dir = chio_test_support::private_tempdir().expect("tempdir");
    let key_id = tenant_key_id().to_hex();
    for value in [
        "generate",
        "1111111111111111111111111111111111111111111111111111111111111111",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_chio-tee"))
            .arg("run")
            .env("CHIO_TEE_RUNTIME_DIR", dir.path())
            .env("CHIO_TEE_TENANT_KEY", value)
            .env("CHIO_TEE_TENANT_KEY_ID", &key_id)
            .env_remove("CHIO_TEE_TENANT_KEY_FILE")
            .stdin(Stdio::null())
            .output()
            .expect("run chio-tee binary");
        assert!(
            !output.status.success(),
            "{value:?} must not configure a tenant"
        );
        assert!(!dir.path().join("captures").exists());
    }
}

#[test]
fn wrong_tenant_capture_frame_is_refused() {
    let dir = chio_test_support::private_tempdir().expect("tempdir");
    let seed_file = write_tenant_seed_file(dir.path());
    let other = Keypair::from_seed(&[0x33; 32]).public_key().id().to_hex();
    let output = run_with_tenant(dir.path(), &seed_file, &other, &[], "");
    assert!(
        !output.status.success(),
        "a mismatched tenant key id must fail closed"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("CHIO_TEE_TENANT_KEY_ID"), "{stderr}");
}

#[test]
fn encoded_length_precedes_label_validation() {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = chio_test_support::private_tempdir().expect("tempdir");
    let path = dir.path().join("short.seed");
    // Wrong role label and one byte short: the length check must refuse it as
    // malformed before any role binding is compared.
    let mut line = String::from("chio-seed.v1 receipt ");
    for byte in &TENANT_SEED[..TENANT_SEED.len() - 1] {
        line.push_str(&format!("{byte:02x}"));
    }
    line.push('\n');
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| file.write_all(line.as_bytes()))
        .expect("write short seed file");
    let output = run_with_tenant(dir.path(), &path, &tenant_key_id().to_hex(), &[], "");
    assert!(!output.status.success(), "a short seed must fail closed");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("malformed"),
        "length must be refused before the role label: {stderr}"
    );
}

#[test]
fn seed_file_bound_to_another_role_is_refused() {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = chio_test_support::private_tempdir().expect("tempdir");
    let path = dir.path().join("receipt.seed");
    let mut line = String::from("chio-seed.v1 receipt ");
    for byte in TENANT_SEED {
        line.push_str(&format!("{byte:02x}"));
    }
    line.push('\n');
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| file.write_all(line.as_bytes()))
        .expect("write receipt seed file");
    let output = run_with_tenant(dir.path(), &path, &tenant_key_id().to_hex(), &[], "");
    assert!(
        !output.status.success(),
        "a non-capture seed must fail closed"
    );
}

/// Run with one tenant variable removed or replaced, and no stdin.
fn run_with_tenant_config(remove: &[&str], envs: &[(&str, &str)]) -> (bool, String, bool) {
    let dir = chio_test_support::private_tempdir().expect("tempdir");
    let seed_file = write_tenant_seed_file(dir.path());
    let mut command = tenant_command(dir.path(), &seed_file, &tenant_key_id().to_hex(), envs);
    for key in remove {
        command.env_remove(key);
    }
    let output = command
        .stdin(Stdio::null())
        .output()
        .expect("run chio-tee binary");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        dir.path().join("captures").exists(),
    )
}

#[test]
fn run_without_a_tenant_id_fails_closed() {
    for (remove, envs) in [
        (&["CHIO_TEE_TENANT_ID"][..], &[][..]),
        (&[][..], &[("CHIO_TEE_TENANT_ID", "  ")][..]),
    ] {
        let (succeeded, stderr, captured) = run_with_tenant_config(remove, envs);
        assert!(!succeeded, "a run with no tenant id must fail closed");
        assert!(stderr.contains("CHIO_TEE_TENANT_ID"), "{stderr}");
        assert!(!captured, "no capture may open without a tenant");
    }
}

#[test]
fn run_without_an_at_rest_key_fails_closed() {
    for (remove, envs) in [
        (&["CHIO_TEE_TENANT_AT_REST_KEY"][..], &[][..]),
        (&[][..], &[("CHIO_TEE_TENANT_AT_REST_KEY", "")][..]),
    ] {
        let (succeeded, stderr, captured) = run_with_tenant_config(remove, envs);
        assert!(!succeeded, "a run with no at-rest key must fail closed");
        assert!(stderr.contains("CHIO_TEE_TENANT_AT_REST_KEY"), "{stderr}");
        assert!(!captured, "no capture may open without an at-rest key");
    }
}

#[test]
fn run_with_an_all_zero_at_rest_key_fails_closed() {
    let zero = "0".repeat(64);
    let (succeeded, stderr, captured) =
        run_with_tenant_config(&[], &[("CHIO_TEE_TENANT_AT_REST_KEY", zero.as_str())]);
    assert!(!succeeded, "an all-zero at-rest key must fail closed");
    assert!(stderr.contains("must not be all zero"), "{stderr}");
    assert!(!captured, "no capture may open under an all-zero key");
}
