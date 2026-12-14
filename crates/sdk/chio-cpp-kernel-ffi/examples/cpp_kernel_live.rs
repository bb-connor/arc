//! Explicit live integration with the separately built C++ ABI 2 test executable.
//! cargo run -p chio-cpp-kernel-ffi --example cpp_kernel_live -- /absolute/path/to/chio_cpp_kernel_tests

use std::{
    error::Error,
    io::{Read, Write},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64ct::{Base64UrlUnpadded, Encoding};
use chio_core_types::{
    canonical_json_bytes,
    capability::{
        attenuation::scope_hash,
        scope::{ChioScope, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    },
    crypto::{sha256_hex, sign_wrapped},
    receipt::{
        body::ChioReceiptBody,
        decision::{Decision, ToolCallAction},
        kinds::TrustLevel,
    },
    AuthorityRole, Keypair, RoleSigner,
};
use chio_kernel_core::subject_proof::{
    DpopProof, DpopProofBody, ProofReplayAuthority, CHIO_DPOP_PROOF_SCHEMA,
};
use serde_json::{json, Value};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const SERVER: &str = "srv-a";
const TOOL: &str = "echo";
const TIMEOUT: Duration = Duration::from_secs(60);

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn send(input: &mut ChildStdin, lines: &[String]) -> Result<()> {
    for line in lines {
        if line.is_empty() || line.contains(['\n', '\r', '\0']) {
            return Err("invalid live protocol line".into());
        }
        writeln!(input, "{line}")?;
    }
    input.flush()?;
    Ok(())
}

fn proof(
    subject: Arc<Keypair>,
    replay_authority: ProofReplayAuthority,
    token: &CapabilityToken,
    arguments: &Value,
    issued_at: u64,
) -> Result<String> {
    let body = DpopProofBody {
        schema: CHIO_DPOP_PROOF_SCHEMA.into(),
        replay_authority,
        capability_id: token.id.clone(),
        tool_server: SERVER.into(),
        tool_name: TOOL.into(),
        action_hash: sha256_hex(&canonical_json_bytes(arguments)?),
        nonce: "cpp-live-nonce-0001".into(),
        issued_at,
        agent_key_id: subject.public_key().id(),
    };
    let signer = RoleSigner::new(AuthorityRole::Subject, subject);
    let (signed, _) = sign_wrapped(&signer, CHIO_DPOP_PROOF_SCHEMA, &body)?;
    let proof = DpopProof {
        body,
        signature: signed.signature,
    };
    Ok(Base64UrlUnpadded::encode_string(&canonical_json_bytes(
        &proof,
    )?))
}

fn exchange(mut input: ChildStdin, mut output: ChildStdout) -> Result<()> {
    let issuer = Arc::new(Keypair::generate());
    let subject = Arc::new(Keypair::generate());
    // Public test vector shared with the two C++ seed-wipe checks.
    let receipt = Arc::new(Keypair::from_seed(&[0x5a; 32]));
    let trusted = issuer.public_key();
    let receipt_only = receipt.public_key();
    let domain = ProofReplayAuthority {
        destination_store_uuid: subject.public_key().id().to_hex(),
        dpop_authority_id: "cpp-live".into(),
        expectation_id: "invoke".into(),
        proof_ttl_secs: 300,
        max_clock_skew_secs: 30,
    };
    let config = json!({
        "capability_issuers": [trusted.to_text()],
        "receipt_signers": [receipt_only.to_text()],
        "proof_replay_authority": domain,
        "proof_nonce_capacity": 4,
    });
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: SERVER.into(),
            tool_name: TOOL.into(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..Default::default()
    };
    send(
        &mut input,
        &[
            config.to_string(),
            trusted.id().to_hex(),
            receipt_only.id().to_hex(),
            scope_hash(&scope)?,
        ],
    )?;
    let mut ready = [0; 6];
    output.read_exact(&mut ready)?;
    if &ready != b"READY\n" {
        return Err("expected READY from C++ kernel".into());
    }
    // Wait for a real second strictly after the instance's construction.
    let started = now()?;
    let issued_at = loop {
        let current = now()?;
        if current > started {
            break current;
        }
        if current < started {
            return Err("clock rolled back after READY".into());
        }
        thread::sleep(Duration::from_millis(10));
    };
    let body = CapabilityTokenBody {
        id: "cap-1".into(),
        issuer: trusted.id(),
        subject: subject.public_key().id(),
        scope,
        issued_at,
        expires_at: issued_at.checked_add(300).ok_or("invalid expiry")?,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    let token = CapabilityToken::sign(body, &RoleSigner::new(AuthorityRole::Capability, issuer))?;
    // The negative control must be authentic under the untrusted issuer.
    let mut other = token.body();
    other.issuer = receipt_only.id();
    let wrong_role =
        CapabilityToken::sign(other, &RoleSigner::new(AuthorityRole::Capability, receipt))?;
    if !token.verify_signature(&trusted)? || !wrong_role.verify_signature(&receipt_only)? {
        return Err("invalid live capability fixture".into());
    }
    let arguments = json!({"msg":"hello"});
    let request = json!({
        "request_id": "req-1", "server_id": SERVER, "tool_name": TOOL, "arguments": arguments,
    });
    let subject_key = subject.public_key().to_text();
    let caller_proof = proof(subject, domain, &token, &arguments, issued_at)?;
    let receipt_body = ChioReceiptBody {
        id: "rcpt-cpp-1".into(),
        timestamp: issued_at,
        capability_id: token.id.clone(),
        tool_server: SERVER.into(),
        tool_name: TOOL.into(),
        action: ToolCallAction::from_parameters(arguments)?,
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: vec![],
        content_hash: sha256_hex(b"{}"),
        policy_hash: "0".repeat(64),
        evidence: vec![],
        metadata: None,
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: receipt_only.id(),
        subject: None,
    };
    send(
        &mut input,
        &[
            request.to_string(),
            serde_json::to_string(&token)?,
            serde_json::to_string(&wrong_role)?,
            subject_key,
            caller_proof,
            serde_json::to_string(&receipt_body)?,
        ],
    )?;
    drop(input);
    let mut pass = [0; 5];
    output.read_exact(&mut pass)?;
    if &pass != b"PASS\n" || output.read(&mut [0])? != 0 {
        return Err("expected PASS and EOF from C++ kernel".into());
    }
    Ok(())
}

fn supervise(child: &mut Child) -> Result<()> {
    let start = Instant::now();
    let input = child.stdin.take().ok_or("missing child stdin")?;
    let output = child.stdout.take().ok_or("missing child stdout")?;
    // Keep blocking reads and writes off the supervisor so even a stalled
    // reader of the large post-quantum tokens cannot defeat the deadline.
    let worker = thread::Builder::new().spawn(move || exchange(input, output))?;
    while !worker.is_finished() {
        if start.elapsed() >= TIMEOUT {
            return Err("C++ live protocol timed out".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
    worker.join().map_err(|_| "live protocol thread failed")??;
    while start.elapsed() < TIMEOUT {
        if let Some(status) = child.try_wait()? {
            if status.success() {
                return Ok(());
            }
            return Err("C++ live test exited unsuccessfully".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err("C++ live test did not exit".into())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = PathBuf::from(args.next().ok_or("missing path to chio_cpp_kernel_tests")?);
    if !path.is_absolute() || args.next().is_some() {
        return Err("expected one absolute path to chio_cpp_kernel_tests".into());
    }
    let mut child = Command::new(path)
        .arg("--live")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = supervise(&mut child);
    if result.is_err() {
        let _ = child.kill();
        child.wait()?;
    }
    result
}
