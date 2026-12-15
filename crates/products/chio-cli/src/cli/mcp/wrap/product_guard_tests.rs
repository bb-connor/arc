use super::*;
use chio_core::{AuthorityRole, Keypair, PublicKey, RoleSigner};
use chio_mcp_adapter::edge::{McpToolInfo, McpToolResult, McpTransport};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const RECEIPT: u8 = 0x31;
const DISPATCH: u8 = 0x32;
const CAPABILITY: u8 = 0x33;
const MANIFEST: u8 = 0x34;
const LOCAL_SLOTS: [(AuthorityRole, u8); 3] = [
    (AuthorityRole::Receipt, RECEIPT),
    (AuthorityRole::Dispatch, DISPATCH),
    (AuthorityRole::Capability, CAPABILITY),
];

fn public_pin(seed: u8) -> PublicKey {
    Keypair::from_seed(&[seed; 32]).public_key()
}

#[cfg(unix)]
fn local_directory(contents: [(AuthorityRole, u8); 3]) -> TestResult<tempfile::TempDir> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let dir = chio_test_support::private_tempdir()?;
    for ((role, _), (binding, seed)) in LOCAL_SLOTS.into_iter().zip(contents) {
        let mut slot = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(dir.path().join(format!("{}.seed", role.as_str())))?;
        let mut digits = zeroize::Zeroizing::new([0_u8; 64]);
        hex::encode_to_slice([seed; 32], &mut digits[..])?;
        write!(slot, "chio-seed.v1 {} ", binding.as_str())?;
        slot.write_all(&digits[..])?;
        slot.write_all(b"\n")?;
    }
    Ok(dir)
}

/// The strict-wrap kernel role files under `directory`, each checked
/// against the standard enrolled key.
fn load_local(
    directory: Option<&std::path::Path>,
) -> Result<chio_kernel::KernelAuthorities, CliError> {
    let file =
        |role: AuthorityRole| directory.map(|dir| dir.join(format!("{}.seed", role.as_str())));
    crate::KernelRoleSeedFiles {
        receipt_seed_file: file(AuthorityRole::Receipt),
        receipt_key: Some(public_pin(RECEIPT)),
        dispatch_seed_file: file(AuthorityRole::Dispatch),
        dispatch_key: Some(public_pin(DISPATCH)),
        capability_seed_file: file(AuthorityRole::Capability),
        capability_key: Some(public_pin(CAPABILITY)),
        ..crate::KernelRoleSeedFiles::default()
    }
    .authorities("--strict-execution-nonce")
}

#[cfg(unix)]
fn test_authorities() -> TestResult<chio_kernel::KernelAuthorities> {
    let dir = local_directory(LOCAL_SLOTS)?;
    Ok(load_local(Some(dir.path()))?)
}

// File custody refuses non-Unix. Exercise the same guard and nonce paths
// there with an explicitly provisioned in-memory test source.
#[cfg(not(unix))]
fn test_authorities() -> TestResult<chio_kernel::KernelAuthorities> {
    struct TestSlots;
    impl chio_kernel::AuthoritySeedSource<RoleSigner> for TestSlots {
        fn seed(
            &self,
            role: AuthorityRole,
        ) -> Result<Option<RoleSigner>, chio_kernel::SeedSourceError> {
            Ok(LOCAL_SLOTS
                .into_iter()
                .find(|(slot, _)| *slot == role)
                .map(|(_, seed)| RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])))))
        }
    }
    Ok(chio_kernel::KernelAuthorities::from_role_seeds(
        &TestSlots,
        chio_kernel::AuthorityProfile::Local,
    )?)
}

struct ObservedChild {
    calls: Arc<AtomicUsize>,
    result: McpToolResult,
}
impl McpTransport for ObservedChild {
    fn list_tools(&self) -> Result<Vec<McpToolInfo>, chio_mcp_adapter::edge::AdapterError> {
        ["http_request", "echo"].into_iter().map(|name| {
            serde_json::from_value(serde_json::json!({"name": name, "inputSchema": {"type":"object"}, "annotations":{"readOnlyHint":true}}))
                .map_err(|error| chio_mcp_adapter::edge::AdapterError::ParseError(error.to_string()))
        }).collect()
    }
    fn call_tool(
        &self,
        _: &str,
        _: serde_json::Value,
    ) -> Result<McpToolResult, chio_mcp_adapter::edge::AdapterError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.result.clone())
    }
}
fn wrapped_child(text: &str) -> TestResult<(KernelMediatedMcpTransport, Arc<AtomicUsize>)> {
    let calls = Arc::new(AtomicUsize::new(0));
    let result =
        serde_json::from_value(serde_json::json!({"content":[{"type":"text","text":text}]}))?;
    let strict = StrictWrap::fixture(
        test_authorities()?,
        "product-test",
        "product-test",
        Some(&public_pin(MANIFEST).to_text()),
    )?;
    let transport = KernelMediatedMcpTransport::new(
        strict,
        Box::new(ObservedChild {
            calls: calls.clone(),
            result,
        }),
        &std::collections::BTreeSet::from(["http_request".into(), "echo".into()]),
    )?;
    assert!(transport.kernel.execution_nonce_required());
    for (role, seed) in LOCAL_SLOTS {
        assert_eq!(transport.kernel.key_id(role), Some(public_pin(seed).id()));
    }
    assert_eq!(transport.agent_id, transport.agent_public_key.id().to_hex());
    Ok((transport, calls))
}

#[test]
fn product_default_guards_wrap_denies_internal_network_before_child_effect() -> TestResult {
    let (transport, calls) = wrapped_child("healthy output")?;
    let frame = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"http_request","arguments":{"url":"http://169.254.169.254/latest/meta-data"}}}).to_string()+"\n";
    let gate = ManifestVerdictGate {
        allowed: std::collections::BTreeSet::from(["http_request".into()]),
    };
    let mut out = Vec::new();
    run_wrap_with_gate(&transport, &gate, frame.as_bytes(), &mut out)?;
    let reply: serde_json::Value = serde_json::from_slice(&out)?;
    assert!(
        reply.get("error").is_some(),
        "private target reached child: {reply}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let receipts = transport.kernel.receipt_log().receipts();
    assert!(!receipts.is_empty());
    let receipt_pin = public_pin(RECEIPT);
    for receipt in &receipts {
        assert_eq!(receipt.signer, receipt_pin.id());
        assert!(
            receipt.verify_signature_for_subject(&receipt_pin, &transport.agent_public_key.id())?
        );
    }
    assert!(receipts.iter().any(|receipt| matches!(
        receipt.decision.as_ref(),
        Some(chio_core::receipt::decision::Decision::Deny { .. })
    )));
    Ok(())
}

#[test]
fn product_default_guards_wrap_sanitizes_observed_output_with_signed_hook_evidence() -> TestResult {
    let secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB";
    let (transport, calls) = wrapped_child(&format!("credential {secret}"))?;
    let output = transport.call_tool("echo", serde_json::json!({"text":"hello"}))?;
    let bytes = serde_json::to_string(&output)?;
    assert!(!bytes.contains(secret), "unredacted output: {bytes}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let receipts = transport.kernel.receipt_log().receipts();
    let receipt = receipts
        .iter()
        .find(|receipt| {
            receipt
                .evidence
                .iter()
                .any(|evidence| evidence.guard_name == "output-sanitizer")
        })
        .ok_or("observed redaction lacks signed hook evidence")?;
    let receipt_pin = public_pin(RECEIPT);
    assert_eq!(receipt.signer, receipt_pin.id());
    assert!(receipt.verify_signature_for_subject(&receipt_pin, &transport.agent_public_key.id())?);
    assert_eq!(receipt.policy_hash, transport.kernel.policy_hash());
    assert_eq!(receipt.policy_hash.len(), 64);
    assert!(receipt
        .evidence
        .iter()
        .any(|evidence| evidence.guard_name == "output-sanitizer" && evidence.verdict));
    assert!(!serde_json::to_string(receipt)?.contains(secret));
    // The default advisory roster is empty; it cannot invent detector signals
    // or promote an observation into a blocking decision.
    assert!(!receipt.evidence.iter().any(|evidence| evidence
        .details
        .as_deref()
        .is_some_and(|details| details.contains("promoted=true"))));
    assert_eq!(
        transport.kernel.guard_names(),
        ["internal-network", "agent-velocity", "advisory-pipeline"]
    );
    assert_eq!(
        transport.kernel.post_invocation_hook_names(),
        ["output-sanitizer"]
    );
    Ok(())
}

#[test]
fn mcp_wrap_without_seed_refuses() {
    assert!(load_local(None).is_err());
    assert!(load_local(Some(std::path::Path::new(""))).is_err());
}

#[cfg(unix)]
#[test]
fn strict_wrap_refuses_misbound_and_reused_local_slots() -> TestResult {
    let mut swapped = LOCAL_SLOTS;
    swapped.swap(0, 1);
    let mut duplicate = LOCAL_SLOTS;
    duplicate[1] = (AuthorityRole::Dispatch, RECEIPT);
    for (contents, expected) in [
        (swapped, "signing seed binding mismatch"),
        (duplicate, "signer key does not match the pinned key"),
    ] {
        let dir = local_directory(contents)?;
        let error = load_local(Some(dir.path()))
            .err()
            .ok_or("invalid slots accepted")?;
        assert!(error.to_string().contains(expected));
    }
    Ok(())
}

#[test]
fn strict_fixture_requires_an_independent_manifest_pin() -> TestResult {
    for pin in [
        None,
        Some(public_pin(MANIFEST).id().to_hex()),
        Some(format!("{} ", public_pin(MANIFEST).to_text())),
        Some(public_pin(RECEIPT).to_text()),
        Some(public_pin(DISPATCH).to_text()),
        Some(public_pin(CAPABILITY).to_text()),
    ] {
        assert!(StrictWrap::fixture(
            test_authorities()?,
            "product-test",
            "product-test",
            pin.as_deref()
        )
        .is_err());
    }
    Ok(())
}

#[test]
fn strict_native_wrap_binds_the_registered_server_and_rejects_discovery_drift() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let child = || -> TestResult<ObservedChild> {
        Ok(ObservedChild {
            calls: calls.clone(),
            result: serde_json::from_value(serde_json::json!({"content":[]}))?,
        })
    };
    let config = chio_mcp_adapter::adapter::McpAdapterConfig {
        server_id: "product-test".into(),
        server_name: "publisher name".into(),
        server_version: "1.0.0".into(),
        signer: public_pin(MANIFEST).id(),
    };
    let signer = RoleSigner::new(
        AuthorityRole::Manifest,
        Arc::new(Keypair::from_seed(&[MANIFEST; 32])),
    );
    let registered = |tools| -> TestResult<Arc<chio_manifest::VerifiedManifestRegistry>> {
        let manifest = chio_mcp_adapter::generate_manifest(&config, tools)?;
        let mut registry = chio_manifest::VerifiedManifestRegistry::default();
        registry.register_public_only(
            chio_manifest::sign_manifest(&manifest, &signer)?,
            &config.server_id,
            &public_pin(MANIFEST),
            chio_manifest::RuntimeToolTopology::local(),
        )?;
        Ok(Arc::new(registry))
    };
    let mut tools = child()?.list_tools()?;
    let registry = registered(tools.clone())?;
    assert!(StrictWrap::native(test_authorities()?, "other-server", &registry).is_err());
    let strict = StrictWrap::native(test_authorities()?, &config.server_id, &registry)?;
    let allowed = std::collections::BTreeSet::from(["echo".into()]);
    let transport = KernelMediatedMcpTransport::new(strict, Box::new(child()?), &allowed)?;
    let token = transport.issue_capability_for_tool("echo")?;
    assert_eq!(token.subject, transport.agent_public_key.id());
    assert!(token.verify_signature(&public_pin(CAPABILITY))?);
    assert!(transport.issue_capability_for_tool("http_request").is_err());

    tools.retain(|tool| tool.name == "echo");
    let drifted = StrictWrap::native(test_authorities()?, &config.server_id, &registered(tools)?)?;
    let error = KernelMediatedMcpTransport::new(drifted, Box::new(child()?), &allowed)
        .err()
        .ok_or("unsigned tool discovery accepted")?;
    assert!(error.to_string().contains("tool count"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}
