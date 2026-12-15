// CLI fixture test asserting the shared wrap response loop and verdict gate.
//
// This test exercises the full `chio mcp wrap` stdio orchestration loop
// without a real wrapped child by feeding the binary the
// `echo_server_fixture.json` corpus through `--e2e-fixture`. The
// fixture mirrors the mcp-adapter test fixture surface:
//
// - A `tools/list` array carrying four tools (echo, read_file,
//   delete_record, fetch_url) with annotation-driven scope hints.
// - A `responses` map keyed by tool name (the echo and read_file rows
//   are populated; the destructive and network rows deliberately deny
//   under the `allow` set).
// - An `allow` set listing the tools the user has promoted in the
//   manifest scaffold.
//
// We then drive the binary with two `tools/call` JSON-RPC frames:
//
// - An allowed call (`echo`) MUST preserve the wrapped content without
//   injecting an unbound verification claim.
// - A denied call (`delete_record`) MUST surface a JSON-RPC error
//   carrying the `urn:chio:error:capability:scope-exceeded` reason code.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::Write;
use std::process::{Command, Stdio};

#[path = "support/wrap_authorities.rs"]
mod wrap_authorities;

fn chio_bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_chio"))
}

fn fixture_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mcp/echo_server_fixture.json")
}

#[test]
fn e2e_wrap_round_trip_content_and_verdict_gate() {
    let mut child = Command::new(chio_bin())
        .args(["mcp", "wrap", "--server-id", "e2e", "--e2e-fixture"])
        .arg(fixture_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn chio mcp wrap");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        let frames = [
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {}
            }),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {}
            }),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "echo", "arguments": { "text": "hello" } }
            }),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "delete_record", "arguments": { "id": "x" } }
            }),
        ];
        for frame in frames {
            writeln!(stdin, "{frame}").expect("write frame");
        }
    }

    let output = child.wait_with_output().expect("wait_with_output");
    assert!(
        output.status.success(),
        "wrap loop failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    let frames: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("frame is JSON"))
        .collect();
    assert_eq!(
        frames.len(),
        4,
        "expected 4 framed responses, got {frames:?}"
    );

    // Frame 0: initialize uses the current MCP protocol version.
    let initialize_response = &frames[0];
    assert_eq!(initialize_response.get("id"), Some(&serde_json::json!(0)));
    assert_eq!(
        initialize_response
            .pointer("/result/protocolVersion")
            .and_then(serde_json::Value::as_str),
        Some("2025-11-25")
    );

    // Frame 1: tools/list passes through and carries every fixture tool.
    let list_response = &frames[1];
    assert_eq!(list_response.get("id"), Some(&serde_json::json!(1)));
    let tools = list_response
        .pointer("/result/tools")
        .and_then(serde_json::Value::as_array)
        .expect("tools array on response");
    assert_eq!(tools.len(), 4, "expected 4 tools in list response");

    // Frame 2: allowed content is retained without an unbound attestation.
    let allowed = &frames[2];
    assert_eq!(allowed.get("id"), Some(&serde_json::json!(2)));
    assert!(allowed.pointer("/result/_meta/chio_verified").is_none());
    assert_eq!(
        allowed
            .pointer("/result/content/0/text")
            .and_then(serde_json::Value::as_str),
        Some("echoed: hello")
    );

    // Frame 3: denied call -- error envelope carries the chio reason code.
    let denied = &frames[3];
    assert_eq!(denied.get("id"), Some(&serde_json::json!(3)));
    let chio_code = denied
        .pointer("/error/data/chio_code")
        .and_then(serde_json::Value::as_str)
        .expect("denied frame has urn:chio: code");
    assert_eq!(chio_code, "urn:chio:error:capability:scope-exceeded");
}

fn strict_fixture(path: &std::path::Path) -> Command {
    let mut command = Command::new(chio_bin());
    command
        .args([
            "mcp",
            "wrap",
            "--server-id",
            "e2e",
            "--strict-execution-nonce",
            "--e2e-fixture",
        ])
        .arg(path);
    command
}

#[cfg(unix)]
#[test]
fn e2e_wrap_strict_execution_nonce_allows_call_through_kernel_path() {
    let custody = chio_test_support::private_tempdir().expect("private Local directory");
    wrap_authorities::install_local(custody.path(), None).expect("provision Local slots");
    let mut child = strict_fixture(&fixture_path())
        .args(wrap_authorities::kernel_role_args(custody.path()))
        .arg("--fixture-manifest-key")
        .arg(wrap_authorities::manifest_pin())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn chio mcp wrap strict");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        let frames = [
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {}
            }),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {}
            }),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "echo", "arguments": { "text": "hello" } }
            }),
        ];
        for frame in frames {
            writeln!(stdin, "{frame}").expect("write frame");
        }
    }

    let output = child.wait_with_output().expect("wait_with_output");
    assert!(
        output.status.success(),
        "strict wrap loop failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    let frames: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("frame is JSON"))
        .collect();
    assert_eq!(
        frames.len(),
        3,
        "expected 3 framed responses, got {frames:?}"
    );

    let allowed = &frames[2];
    assert_eq!(allowed.get("id"), Some(&serde_json::json!(2)));
    assert!(
        allowed.get("error").is_none(),
        "strict nonce call must return a successful MCP result: {allowed:?}"
    );
    assert!(allowed.pointer("/result/_meta/chio_verified").is_none());
    assert_eq!(
        allowed
            .pointer("/result/content/0/text")
            .and_then(serde_json::Value::as_str),
        Some("echoed: hello")
    );
}

fn assert_before_fixture(command: &mut Command, expected: &str) {
    let output = command.output().expect("invoke strict wrap");
    assert!(
        !output.status.success(),
        "strict wrap accepted missing custody"
    );
    assert!(output.stdout.is_empty(), "unexpected MCP output");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains(expected),
        "expected {expected:?}, got {error}"
    );
}

#[test]
fn mcp_wrap_without_seed_refuses() {
    let empty = chio_test_support::private_tempdir().expect("empty Local directory");
    // A fixture read before custody validation would surface a different error.
    let absent = empty.path().join("absent.json");
    let mut command = strict_fixture(&absent);
    command
        .arg("--fixture-manifest-key")
        .arg(wrap_authorities::manifest_pin());
    assert_before_fixture(
        &mut command,
        "--strict-execution-nonce requires --kernel-receipt-seed-file",
    );
    command.args(wrap_authorities::kernel_role_args(empty.path()));
    #[cfg(unix)]
    assert_missing_slot(&mut command, empty.path(), "receipt");
    #[cfg(not(unix))]
    assert_before_fixture(&mut command, "private role seed files require a Unix host");
    assert_eq!(
        empty
            .path()
            .read_dir()
            .expect("inspect empty directory")
            .count(),
        0
    );
}

#[cfg(unix)]
fn assert_missing_slot(command: &mut Command, directory: &std::path::Path, role: &str) {
    let slot = directory.join(format!("{role}.seed"));
    let path = slot.display();
    assert_before_fixture(
        command,
        &format!(
            "no seed file at {path}; create it with: chio key generate --role {role} --out {path}"
        ),
    );
    assert!(!slot.exists(), "wrap created a missing slot");
}

#[cfg(unix)]
#[test]
fn strict_wrap_requires_each_local_slot_before_reading_fixture() -> std::io::Result<()> {
    use chio_core::crypto::AuthorityRole;

    for role in [
        AuthorityRole::Receipt,
        AuthorityRole::Dispatch,
        AuthorityRole::Capability,
    ] {
        let custody = chio_test_support::private_tempdir()?;
        wrap_authorities::install_local(custody.path(), Some(role))?;
        let mut command = strict_fixture(&custody.path().join("absent.json"));
        command
            .args(wrap_authorities::kernel_role_args(custody.path()))
            .arg("--fixture-manifest-key")
            .arg(wrap_authorities::manifest_pin());
        assert_missing_slot(&mut command, custody.path(), role.as_str());
        assert_eq!(custody.path().read_dir()?.count(), 2);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn strict_wrap_requires_an_independent_fixture_manifest_key() -> std::io::Result<()> {
    let custody = chio_test_support::private_tempdir()?;
    wrap_authorities::install_local(custody.path(), None)?;
    let mut command = strict_fixture(&custody.path().join("absent.json"));
    command.args(wrap_authorities::kernel_role_args(custody.path()));
    assert_before_fixture(
        &mut command,
        "strict --e2e-fixture requires --fixture-manifest-key",
    );
    let receipt = chio_core::Keypair::from_seed(&[0x11; 32]).public_key();
    command.arg("--fixture-manifest-key").arg(receipt.to_text());
    assert_before_fixture(
        &mut command,
        "strict MCP Manifest key duplicates the kernel receipt key",
    );
    Ok(())
}
