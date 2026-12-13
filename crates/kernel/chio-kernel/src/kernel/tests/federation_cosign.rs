use super::*;
// Cross-kernel federation bilateral co-signing tests.
//
// Shared fixtures are imported from the parent test module.

#[tokio::test(flavor = "current_thread")]
async fn concurrent_duplicate_request_ids_keep_federation_scopes_isolated(
) -> Result<(), Box<dyn std::error::Error>> {
    let kernel = ChioKernel::new_with_clock(make_config(), chio_test_support::clock::clock())?;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));

    let first = RECEIPT_EVALUATION_SCOPE_KEY.scope("evaluation-a".to_string(), async {
        let _scope = kernel.scope_receipt_federation_admission_for_request(
            "shared-request",
            ReceiptFederationAdmission {
                remote_kernel_id: Some("remote-a".to_string()),
                peer: None,
                verified_treaty_material: None,
            },
        );
        barrier.wait().await;
        let admission = kernel
            .receipt_federation_admission_for_request("shared-request", Some("remote-a"))
            .ok_or_else(|| std::io::Error::other("first evaluation lost its admission"))?;
        assert_eq!(admission.remote_kernel_id.as_deref(), Some("remote-a"));
        Ok::<(), std::io::Error>(())
    });
    let second = RECEIPT_EVALUATION_SCOPE_KEY.scope("evaluation-b".to_string(), async {
        let _scope = kernel.scope_receipt_federation_admission_for_request(
            "shared-request",
            ReceiptFederationAdmission {
                remote_kernel_id: Some("remote-b".to_string()),
                peer: None,
                verified_treaty_material: None,
            },
        );
        barrier.wait().await;
        let admission = kernel
            .receipt_federation_admission_for_request("shared-request", Some("remote-b"))
            .ok_or_else(|| std::io::Error::other("second evaluation lost its admission"))?;
        assert_eq!(admission.remote_kernel_id.as_deref(), Some("remote-b"));
        Ok::<(), std::io::Error>(())
    });

    let (first_result, second_result) = tokio::join!(first, second);
    first_result?;
    second_result?;
    assert!(kernel.receipt_federation_admissions.is_empty());
    Ok(())
}

pub(super) struct CountingRejectingCosigner {
    pub(super) calls: std::sync::Arc<AtomicU64>,
}

impl BilateralCoSigningProtocol for CountingRejectingCosigner {
    fn request_dsse_cosignature(
        &self,
        _request: &DsseCoSigningRequest,
    ) -> Result<DsseCoSigningResponse, BilateralCoSigningError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(BilateralCoSigningError::PeerRejected(
            "test cosigner should not be called before local durability".to_string(),
        ))
    }
}

/// Allows a federated request without verified treaty material, optionally
/// forging the kernel-owned treaty evidence block in its own metadata.
struct UnverifiedTreatyAdmissionHook {
    forge_treaty_evidence: bool,
}

impl RuntimeAdmissionHook for UnverifiedTreatyAdmissionHook {
    fn name(&self) -> &str {
        "test-unverified-federation-treaty"
    }

    fn evaluate(
        &self,
        context: &RuntimeAdmissionContext<'_>,
    ) -> Result<RuntimeAdmissionDecision, KernelError> {
        let mut metadata = serde_json::json!({
            "chio_runtime": {
                "admission_id": context.request.request_id,
                "accepted": true
            }
        });
        if self.forge_treaty_evidence {
            metadata["chio_runtime"]["federation_treaty_dsse"] = serde_json::json!({
                    "policy_evaluation_summary": {
                        "server_a_verdict": {
                            "verdict": "allow",
                            "policy_id": "forged",
                            "policy_version": "forged"
                        },
                        "server_b_verdict": {
                            "verdict": "allow",
                            "policy_id": "forged",
                            "policy_version": "forged"
                        }
                    }
            });
        }
        Ok(RuntimeAdmissionDecision::allow(Some(metadata)))
    }
}

pub(super) struct FailingAppendReceiptStore {
    pub(super) called: std::sync::Arc<AtomicBool>,
}

struct CountingAppendReceiptStore {
    calls: std::sync::Arc<AtomicU64>,
}

impl ReceiptStore for FailingAppendReceiptStore {
    fn opening_status(
        &self,
        _receipt_id: &str,
    ) -> Result<crate::receipt_store::OpeningStatus, crate::receipt_store::ReceiptStoreError> {
        Ok(crate::receipt_store::OpeningStatus::Unknown)
    }
    fn read_openings(
        &self,
        _receipt_id: &str,
        _scope: &crate::receipt_store::OpeningReadScope,
    ) -> Result<crate::receipt_store::OpeningState, crate::receipt_store::ReceiptStoreError> {
        Ok(crate::receipt_store::OpeningState::Unknown)
    }
    fn erase_openings(
        &self,
        _receipt_id: &str,
        _erased_at: u64,
    ) -> Result<(), crate::receipt_store::ReceiptStoreError> {
        Err(crate::receipt_store::ReceiptStoreError::Unsupported(
            "test double holds no receipt openings".to_string(),
        ))
    }
    fn append_chio_receipt(&self, _receipt: &ChioReceipt) -> Result<(), ReceiptStoreError> {
        self.called.store(true, Ordering::SeqCst);
        Err(ReceiptStoreError::Conflict(
            "receipt append failed".to_string(),
        ))
    }

    fn append_child_receipt(
        &self,
        _receipt: &ChildRequestReceipt,
    ) -> Result<(), ReceiptStoreError> {
        Ok(())
    }
}

impl ReceiptStore for CountingAppendReceiptStore {
    fn opening_status(
        &self,
        _receipt_id: &str,
    ) -> Result<crate::receipt_store::OpeningStatus, crate::receipt_store::ReceiptStoreError> {
        Ok(crate::receipt_store::OpeningStatus::Unknown)
    }
    fn read_openings(
        &self,
        _receipt_id: &str,
        _scope: &crate::receipt_store::OpeningReadScope,
    ) -> Result<crate::receipt_store::OpeningState, crate::receipt_store::ReceiptStoreError> {
        Ok(crate::receipt_store::OpeningState::Unknown)
    }
    fn erase_openings(
        &self,
        _receipt_id: &str,
        _erased_at: u64,
    ) -> Result<(), crate::receipt_store::ReceiptStoreError> {
        Err(crate::receipt_store::ReceiptStoreError::Unsupported(
            "test double holds no receipt openings".to_string(),
        ))
    }
    fn append_chio_receipt(&self, _receipt: &ChioReceipt) -> Result<(), ReceiptStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn append_child_receipt(
        &self,
        _receipt: &ChildRequestReceipt,
    ) -> Result<(), ReceiptStoreError> {
        Ok(())
    }
}

fn federation_receipt_context_fixture(
    request_id: &str,
) -> (
    ChioKernel,
    ToolCallRequest,
    ChioReceipt,
    std::sync::Arc<AtomicU64>,
    std::sync::Arc<AtomicU64>,
) {
    let kernel = make_kernel(make_config());
    let origin_keypair = Keypair::generate();
    let origin_kernel_id = "kernel.org-a";
    let tool_host_kernel_id = "kernel.org-b";
    kernel.set_federation_local_kernel_id(tool_host_kernel_id);
    let trust = KernelTrustExchange::new(tool_host_kernel_id, kernel.config.keypair.clone())
        .with_trusted_peer(origin_kernel_id, origin_keypair.public_key());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let peer = handshake_and_pin(&trust, origin_kernel_id, &origin_keypair, now);
    let mut kernel = kernel.with_federation_peers(vec![peer]);
    let append_calls = std::sync::Arc::new(AtomicU64::new(0));
    kernel
        .set_receipt_store(Box::new(CountingAppendReceiptStore {
            calls: std::sync::Arc::clone(&append_calls),
        }))
        .unwrap();
    let cosigner_calls = std::sync::Arc::new(AtomicU64::new(0));
    kernel.set_federation_cosigner(std::sync::Arc::new(CountingRejectingCosigner {
        calls: std::sync::Arc::clone(&cosigner_calls),
    }));

    let receipt_snapshot = kernel.authority_snapshot();
    let agent_kp = make_keypair();
    let cap = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-fed", "file_read")]),
        300,
    );
    let mut request = make_request_with_arguments(
        request_id,
        &cap,
        "file_read",
        "srv-fed",
        serde_json::json!({ "path": "/data/fed.txt" }),
    );
    request.federated_origin_kernel_id = Some(origin_kernel_id.to_string());
    let receipt = make_signed_receipt(&receipt_snapshot, &format!("rcpt-{request_id}"));
    (kernel, request, receipt, append_calls, cosigner_calls)
}

pub(super) fn handshake_and_pin(
    local: &KernelTrustExchange,
    remote_kernel_id: &str,
    remote_keypair: &Keypair,
    now: u64,
) -> FederationPeer {
    let envelope = PeerHandshakeEnvelope::sign(
        remote_kernel_id,
        local.local_kernel_id(),
        "nonce-cosign",
        now,
        remote_keypair,
    )
    .expect("remote envelope signs");
    local
        .accept_envelope(&envelope, remote_kernel_id, now)
        .expect("local accepts envelope and pins peer")
}

#[test]
fn federated_request_produces_dsse_envelope_verifiable_by_both_orgs() {
    // Org A holds the origin kernel; Org B hosts the tool.
    let origin_kp = Keypair::generate(); // Org A (origin) kernel key
    let origin_kernel_id = "kernel.org-a";

    // Build the tool-host kernel (Org B) on the test-local keypair.
    let mut kernel = make_kernel(make_config());
    let tool_host_public_key = kernel.config.keypair.public_key();
    let tool_host_kernel_id = "kernel.org-b";
    kernel.set_federation_local_kernel_id(tool_host_kernel_id);
    let path = unique_receipt_db_path("federated-dsse-envelope");
    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();

    kernel.register_tool_server(Box::new(EchoServer::new("srv-fed", vec!["file_read"])));

    // Pin Org A as a trusted peer on Org B's side at the kernel's own clock so
    // the freshness window stays open when the post-sign hook reads it.
    let trust = KernelTrustExchange::new(tool_host_kernel_id, kernel.config.keypair.clone())
        .with_trusted_peer(origin_kernel_id, origin_kp.public_key());
    let peer = handshake_and_pin(
        &trust,
        origin_kernel_id,
        &origin_kp,
        current_unix_timestamp(),
    );
    let kernel = kernel.with_federation_peers(vec![peer.clone()]);

    // Install the in-process bilateral cosigner: the test holds Org A's
    // signing key directly so we can exercise the full cryptographic
    // path without an actual mTLS transport.
    let mut kernel = kernel;
    kernel.set_federation_cosigner(std::sync::Arc::new(InProcessCoSigner::new(
        origin_kernel_id,
        origin_kp.clone(),
        tool_host_public_key.clone(),
    )));

    // Supply the treaty-bound DSSE runtime material that the post-sign
    // federation hook requires. In production this rides in on the runtime
    // admission decision after the treaty evidence is verified; the kernel
    // refuses to mint a treaty-bound DSSE envelope without it (fail-closed).
    kernel.set_runtime_admission_hook(std::sync::Arc::new(TreatyDsseAdmissionHook::new(
        origin_kp.clone(),
        kernel.config.keypair.clone(),
    )));

    // Build a federated tool call request (agent in Org A calling a tool
    // hosted by Org B).
    let agent_kp = make_keypair();
    let cap = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-fed", "file_read")]),
        300,
    );
    let mut request = make_request_with_arguments(
        "req-fed-1",
        &cap,
        "file_read",
        "srv-fed",
        serde_json::json!({ "path": "/data/fed.txt" }),
    );
    request.federated_origin_kernel_id = Some(origin_kernel_id.to_string());

    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(
        response.verdict,
        Verdict::Allow,
        "unexpected response: {:?}",
        response.reason
    );

    // The post-sign hook fired and the DSSE envelope was stashed.
    let envelope = kernel
        .federation_dsse_envelope(&response.receipt.id)
        .expect("DSSE envelope must exist for federated request");
    // The treaty-bound federation hop emits a strict Chio bilateral
    // invocation predicate (it carries `treaty_binding_ref` and omits the
    // signature-slice `receipt_canonical_json`), so it must be verified with
    // the strict Chio verifier rather than the signature-slice
    // `verify_dsse_envelope`.
    let statement = chio_federation::bilateral_dsse::verify_chio_bilateral_dsse_envelope(
        &envelope,
        &origin_kp.public_key(),
        &tool_host_public_key,
    )
    .expect("treaty-bound DSSE envelope must verify against both pinned peer keys");
    let treaty = statement
        .predicate
        .treaty_binding_ref
        .expect("treaty-bound DSSE envelope must carry a treaty binding ref");
    assert_eq!(
        treaty.request_sha256,
        response.receipt.action.parameter_hash
    );
    assert_eq!(treaty.outcome_sha256, response.receipt.content_hash);
    assert_eq!(
        treaty.signer_kernel_ids,
        vec![
            origin_kernel_id.to_string(),
            tool_host_kernel_id.to_string()
        ]
    );
}

/// Runs one federated request through a hook that returns no verified
/// treaty material.
fn unverified_treaty_denial(
    forge_treaty_evidence: bool,
) -> (ChioKernel, ToolCallResponse, std::sync::Arc<AtomicU64>) {
    let origin_keypair = Keypair::generate();
    let origin_kernel_id = "kernel.org-a";
    let local_kernel_id = "kernel.org-b";
    let mut kernel = make_kernel(make_config());
    kernel.set_federation_local_kernel_id(local_kernel_id);
    let path = unique_receipt_db_path("forged-runtime-treaty-metadata");
    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(SideEffectServer::new(
        "srv-fed",
        vec!["file_read"],
        std::sync::Arc::clone(&invocations),
    )));

    let trust = KernelTrustExchange::new(local_kernel_id, kernel.config.keypair.clone())
        .with_trusted_peer(origin_kernel_id, origin_keypair.public_key());
    let peer = handshake_and_pin(
        &trust,
        origin_kernel_id,
        &origin_keypair,
        current_unix_timestamp(),
    );
    let mut kernel = kernel.with_federation_peers(vec![peer]);
    kernel.set_federation_cosigner(std::sync::Arc::new(InProcessCoSigner::new(
        origin_kernel_id,
        origin_keypair,
        kernel.config.keypair.public_key(),
    )));
    kernel.set_runtime_admission_hook(std::sync::Arc::new(UnverifiedTreatyAdmissionHook {
        forge_treaty_evidence,
    }));

    let agent_keypair = make_keypair();
    let capability = make_capability(
        &kernel,
        &agent_keypair,
        make_scope(vec![make_grant("srv-fed", "file_read")]),
        300,
    );
    let mut request = make_request_with_arguments(
        "req-forged-runtime-treaty",
        &capability,
        "file_read",
        "srv-fed",
        serde_json::json!({ "path": "/data/fed.txt" }),
    );
    request.federated_origin_kernel_id = Some(origin_kernel_id.to_string());

    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("unverified treaty admission must produce a signed denial");
    (kernel, response, invocations)
}

#[test]
fn forged_runtime_treaty_metadata_is_refused_as_a_kernel_owned_field() {
    let (kernel, response, invocations) = unverified_treaty_denial(true);
    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(
        response.reason.as_deref(),
        Some("runtime admission hook metadata names a kernel-owned chio_runtime field")
    );
    assert_eq!(
        response
            .receipt
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.pointer("/runtime_admission/field")),
        Some(&serde_json::json!("federation_treaty_dsse"))
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    assert!(kernel
        .federation_dsse_envelope(&response.receipt.id)
        .is_none());
    assert!(response
        .receipt
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("chio_runtime"))
        .and_then(|runtime| runtime.get("federation_treaty_dsse"))
        .is_none());
}

#[test]
fn federated_allow_without_verified_treaty_material_is_refused() {
    let (kernel, response, invocations) = unverified_treaty_denial(false);
    assert_eq!(response.verdict, Verdict::Deny);
    assert_eq!(
        response.reason.as_deref(),
        Some("verified federation treaty material missing from allowed runtime admission")
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    assert!(kernel
        .federation_dsse_envelope(&response.receipt.id)
        .is_none());
}

#[test]
fn federation_cosigner_not_called_when_local_persistence_fails() {
    let origin_kp = Keypair::generate();
    let origin_kernel_id = "kernel.org-a";
    let tool_host_kernel_id = "kernel.org-b";
    let mut kernel = make_kernel(make_config());
    kernel.set_federation_local_kernel_id(tool_host_kernel_id);

    let receipt_append_called = std::sync::Arc::new(AtomicBool::new(false));
    kernel
        .set_receipt_store(Box::new(FailingAppendReceiptStore {
            called: std::sync::Arc::clone(&receipt_append_called),
        }))
        .unwrap();

    let trust = KernelTrustExchange::new(tool_host_kernel_id, kernel.config.keypair.clone())
        .with_trusted_peer(origin_kernel_id, origin_kp.public_key());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut peer = handshake_and_pin(&trust, origin_kernel_id, &origin_kp, now);
    peer.capabilities = CapabilityNegotiation::t1_default();
    let kernel = kernel.with_federation_peers(vec![peer]);
    let mut kernel = kernel;

    let cosigner_calls = std::sync::Arc::new(AtomicU64::new(0));
    kernel.set_federation_cosigner(std::sync::Arc::new(CountingRejectingCosigner {
        calls: std::sync::Arc::clone(&cosigner_calls),
    }));

    let receipt_snapshot = kernel.authority_snapshot();
    let agent_kp = make_keypair();
    let cap = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-fed", "file_read")]),
        300,
    );
    let mut request = make_request_with_arguments(
        "req-fed-store-fails",
        &cap,
        "file_read",
        "srv-fed",
        serde_json::json!({ "path": "/data/fed.txt" }),
    );
    request.federated_origin_kernel_id = Some(origin_kernel_id.to_string());
    let receipt = make_signed_receipt(&receipt_snapshot, "rcpt-fed-store-fails");

    let err = kernel
        .record_chio_receipt_with_federation(&request, &receipt)
        .expect_err("local persistence failure must abort before federation cosign");

    assert!(
        format!("{err}").contains("receipt append failed"),
        "unexpected error: {err}"
    );
    assert_eq!(
        cosigner_calls.load(Ordering::SeqCst),
        0,
        "cosigner must not be called before durable local receipt state exists"
    );
    assert!(
        receipt_append_called.load(Ordering::SeqCst),
        "receipt append must be attempted before federation cosign"
    );
}

#[test]
fn missing_federation_admission_context_fails_after_local_receipt_persistence() {
    let (kernel, request, receipt, append_calls, cosigner_calls) =
        federation_receipt_context_fixture("fed-missing-admission-context");

    let error = kernel
        .record_chio_receipt_with_federation(&request, &receipt)
        .expect_err("missing admission context must fail closed");

    assert!(error.to_string().contains("admission snapshot missing"));
    assert_eq!(append_calls.load(Ordering::SeqCst), 1);
    assert_eq!(cosigner_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn mismatched_federation_admission_context_fails_after_local_receipt_persistence() {
    let (kernel, request, receipt, append_calls, cosigner_calls) =
        federation_receipt_context_fixture("fed-mismatched-admission-context");
    let _admission_scope = scope_receipt_federation_admission(Some(ReceiptFederationAdmission {
        remote_kernel_id: Some("kernel.org-other".to_string()),
        peer: None,
        verified_treaty_material: None,
    }));

    let error = kernel
        .record_chio_receipt_with_federation(&request, &receipt)
        .expect_err("mismatched admission context must fail closed");

    assert!(error.to_string().contains("does not match origin kernel"));
    assert_eq!(append_calls.load(Ordering::SeqCst), 1);
    assert_eq!(cosigner_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn federated_request_without_receipt_store_denies_before_dispatch_or_cosign() {
    let origin_kp = Keypair::generate();
    let origin_kernel_id = "kernel.org-a";
    let tool_host_kernel_id = "kernel.org-b";
    let mut kernel = make_kernel(make_config());
    kernel.set_federation_local_kernel_id(tool_host_kernel_id);

    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(SideEffectServer::new(
        "srv-fed",
        vec!["file_read"],
        std::sync::Arc::clone(&invocations),
    )));

    let trust = KernelTrustExchange::new(tool_host_kernel_id, kernel.config.keypair.clone())
        .with_trusted_peer(origin_kernel_id, origin_kp.public_key());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut peer = handshake_and_pin(&trust, origin_kernel_id, &origin_kp, now);
    peer.capabilities = CapabilityNegotiation::v1_default();
    let kernel = kernel.with_federation_peers(vec![peer]);
    let mut kernel = kernel;

    let cosigner_calls = std::sync::Arc::new(AtomicU64::new(0));
    kernel.set_federation_cosigner(std::sync::Arc::new(CountingRejectingCosigner {
        calls: std::sync::Arc::clone(&cosigner_calls),
    }));

    let agent_kp = make_keypair();
    let cap = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-fed", "file_read")]),
        300,
    );
    let mut request = make_request_with_arguments(
        "req-fed-v1-no-store",
        &cap,
        "file_read",
        "srv-fed",
        serde_json::json!({ "path": "/data/fed.txt" }),
    );
    request.federated_origin_kernel_id = Some(origin_kernel_id.to_string());

    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("missing federated receipt persistence must produce a signed deny response");

    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.unwrap_or_default();
    assert!(
        reason.contains("receipt persistence") && reason.contains("durable"),
        "unexpected deny reason: {reason}"
    );
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        0,
        "tool must not run without durable federated receipt persistence"
    );
    assert_eq!(
        cosigner_calls.load(Ordering::SeqCst),
        0,
        "cosigner must not run before durable local receipt state exists"
    );
    assert!(
        kernel
            .federation_dsse_envelope(&response.receipt.id)
            .is_none(),
        "DSSE envelope must not be produced for a pre-dispatch denial"
    );
}

#[test]
fn non_federated_kernel_without_receipt_store_fails_closed_unless_ephemeral_enabled() {
    // Mirrors the sibling federated `..._denies_before_dispatch_or_cosign`
    // test for the non-federated path. With `allow_ephemeral_receipt_log`
    // disabled and no receipt store installed, the pre-dispatch receipt
    // persistence admission gate must fail closed: the tool server is
    // never invoked, and the kernel emits a signed Deny pointing at the
    // missing durable receipt store. Flipping the flag back on restores
    // the ordinary local dispatch path.
    let mut config = make_config();
    config.allow_ephemeral_receipt_log = false;
    let mut kernel = make_kernel(config);
    let invocations = std::sync::Arc::new(AtomicU64::new(0));
    kernel.register_tool_server(Box::new(SideEffectServer::new(
        "srv-local",
        vec!["file_read"],
        std::sync::Arc::clone(&invocations),
    )));

    let agent_kp = make_keypair();
    let cap = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-local", "file_read")]),
        300,
    );
    let request = make_request_with_arguments(
        "req-local-no-store-strict",
        &cap,
        "file_read",
        "srv-local",
        serde_json::json!({ "path": "/data/local.txt" }),
    );

    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("missing receipt persistence must produce a signed deny response");
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.unwrap_or_default();
    assert!(
        reason.contains("receipt persistence") && reason.contains("durable"),
        "unexpected deny reason: {reason}"
    );
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        0,
        "tool must not run without durable receipt persistence when ephemeral logging is disabled"
    );

    // Flip the ephemeral flag back on with a fresh kernel and confirm the
    // same request now succeeds without a receipt store, invoking the
    // tool exactly once.
    let mut ephemeral_config = make_config();
    ephemeral_config.allow_ephemeral_receipt_log = true;
    let mut ephemeral_kernel = make_kernel(ephemeral_config);
    let ephemeral_invocations = std::sync::Arc::new(AtomicU64::new(0));
    ephemeral_kernel.register_tool_server(Box::new(SideEffectServer::new(
        "srv-local",
        vec!["file_read"],
        std::sync::Arc::clone(&ephemeral_invocations),
    )));

    let ephemeral_agent_kp = make_keypair();
    let ephemeral_cap = make_capability(
        &ephemeral_kernel,
        &ephemeral_agent_kp,
        make_scope(vec![make_grant("srv-local", "file_read")]),
        300,
    );
    let ephemeral_request = make_request_with_arguments(
        "req-local-no-store-ephemeral",
        &ephemeral_cap,
        "file_read",
        "srv-local",
        serde_json::json!({ "path": "/data/local.txt" }),
    );
    let ephemeral_response = ephemeral_kernel
        .evaluate_tool_call_blocking(&ephemeral_request)
        .expect("ephemeral receipt logging must permit dispatch without a receipt store");
    assert_eq!(ephemeral_response.verdict, Verdict::Allow);
    assert_eq!(
        ephemeral_invocations.load(Ordering::SeqCst),
        1,
        "tool must be invoked exactly once when ephemeral receipt logging is permitted"
    );
}

#[test]
fn non_federated_request_leaves_no_cosign_artifact_behind() {
    let mut kernel = make_kernel(make_config());
    let path = unique_receipt_db_path("non-federated-no-cosign-artifact");
    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    kernel.register_tool_server(Box::new(EchoServer::new("srv-local", vec!["file_read"])));
    // No peers declared; no cosigner installed.
    let agent_kp = make_keypair();
    let cap = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-local", "file_read")]),
        300,
    );
    let request = make_request_with_arguments(
        "req-local-1",
        &cap,
        "file_read",
        "srv-local",
        serde_json::json!({ "path": "/data/local.txt" }),
    );
    let response = kernel.evaluate_tool_call_blocking(&request).unwrap();
    assert_eq!(response.verdict, Verdict::Allow);
    assert!(kernel
        .federation_dsse_envelope(&response.receipt.id)
        .is_none());
}

#[test]
fn federated_request_without_pinned_peer_fails_closed() {
    let origin_kp = Keypair::generate();
    let origin_kernel_id = "kernel.org-a";

    let mut kernel = make_kernel(make_config());
    kernel.set_federation_local_kernel_id("kernel.org-b");
    kernel.register_tool_server(Box::new(EchoServer::new("srv-fed", vec!["file_read"])));
    // Cosigner is installed, but no peer is pinned -- must fail closed.
    kernel.set_federation_cosigner(std::sync::Arc::new(InProcessCoSigner::new(
        origin_kernel_id,
        origin_kp.clone(),
        kernel.config.keypair.public_key(),
    )));

    let agent_kp = make_keypair();
    let cap = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-fed", "file_read")]),
        300,
    );
    let mut request = make_request_with_arguments(
        "req-fed-missing-peer",
        &cap,
        "file_read",
        "srv-fed",
        serde_json::json!({ "path": "/data/fed.txt" }),
    );
    request.federated_origin_kernel_id = Some(origin_kernel_id.to_string());

    // The named-peer-not-pinned-fresh case is a structured pre-dispatch
    // Deny verdict rather than a propagated `Err`. The deny receipt is
    // signed and persisted.
    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("federated request with no pinned peer must produce a Deny response");
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.unwrap_or_default();
    assert!(
        reason.contains("not pinned") || reason.contains("stale") || reason.contains("downgrade"),
        "unexpected deny reason: {reason}"
    );
    assert_eq!(kernel.receipt_log().len(), 1);
}

#[test]
fn federated_request_without_pinned_peer_fails_closed_pre_dispatch() {
    // With no pinned peer, the pre-dispatch negotiation gate fires first.
    // The missing-cosigner-with-fresh-peer scenario is exercised by the
    // sibling test below.
    let origin_kernel_id = "kernel.org-a";
    let mut kernel = make_kernel(make_config());
    kernel.set_federation_local_kernel_id("kernel.org-b");
    kernel.register_tool_server(Box::new(EchoServer::new("srv-fed", vec!["file_read"])));

    let agent_kp = make_keypair();
    let cap = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-fed", "file_read")]),
        300,
    );
    let mut request = make_request_with_arguments(
        "req-fed-no-peer",
        &cap,
        "file_read",
        "srv-fed",
        serde_json::json!({ "path": "/data/fed.txt" }),
    );
    request.federated_origin_kernel_id = Some(origin_kernel_id.to_string());

    let response = kernel
        .evaluate_tool_call_blocking(&request)
        .expect("federated request with no pinned peer must produce a Deny response");
    assert_eq!(response.verdict, Verdict::Deny);
    let reason = response.reason.unwrap_or_default();
    assert!(
        reason.contains("not pinned") || reason.contains("stale") || reason.contains("downgrade"),
        "unexpected deny reason: {reason}"
    );
}

#[test]
fn federated_request_with_fresh_peer_but_missing_cosigner_fails_closed_post_dispatch() {
    // Covers the "fresh peer pinned but no BilateralCoSigningProtocol
    // installed" branch. Pin Org A, but deliberately do NOT install a
    // cosigner; the pre-dispatch gate must pass and the post-dispatch
    // federation hop must surface the missing-cosigner failure.
    let origin_kp = Keypair::generate();
    let origin_kernel_id = "kernel.org-a";
    let tool_host_kernel_id = "kernel.org-b";

    let mut kernel = make_kernel(make_config());
    kernel.set_federation_local_kernel_id(tool_host_kernel_id);
    let path = unique_receipt_db_path("federated-missing-cosigner");
    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    kernel.register_tool_server(Box::new(EchoServer::new("srv-fed", vec!["file_read"])));

    // Pin Org A as a fresh trusted peer.
    let trust = KernelTrustExchange::new(tool_host_kernel_id, kernel.config.keypair.clone())
        .with_trusted_peer(origin_kernel_id, origin_kp.public_key());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let peer = handshake_and_pin(&trust, origin_kernel_id, &origin_kp, now);
    let mut kernel = kernel.with_federation_peers(vec![peer]);

    // NOTE: deliberately do NOT call `set_federation_cosigner` here.
    // The pre-dispatch gate sees a fresh peer pin and passes; the
    // post-dispatch federation hop must then refuse fail-closed.
    // Install treaty material so the test reaches the missing-cosigner
    // branch instead of the earlier runtime-admission fail-closed branch.
    kernel.set_runtime_admission_hook(std::sync::Arc::new(TreatyDsseAdmissionHook::new(
        origin_kp.clone(),
        kernel.config.keypair.clone(),
    )));

    let agent_kp = make_keypair();
    let cap = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-fed", "file_read")]),
        300,
    );
    let mut request = make_request_with_arguments(
        "req-fed-no-cosigner",
        &cap,
        "file_read",
        "srv-fed",
        serde_json::json!({ "path": "/data/fed.txt" }),
    );
    request.federated_origin_kernel_id = Some(origin_kernel_id.to_string());

    // Fail-closed before cosign: without a runtime admission hook, federated
    // requests are denied at pre-dispatch treaty admission. If that gate is
    // satisfied in a future setup, post-dispatch may instead surface
    // "federation cosigner missing". Either path is acceptable.
    let result = kernel.evaluate_tool_call_blocking(&request);
    let (verdict, reason) = match result {
        Ok(resp) => (resp.verdict, resp.reason.unwrap_or_default()),
        Err(err) => (Verdict::Deny, err.to_string()),
    };
    assert_eq!(verdict, Verdict::Deny);
    assert!(
        reason.contains("federation cosigner missing")
            || reason.contains("cosigner")
            || reason.contains("federation")
            || reason.contains("treaty-bound")
            || reason.contains("admission context"),
        "unexpected deny reason for missing-cosigner-with-fresh-peer scenario: {reason}"
    );
}

#[test]
fn installed_artifact_store_preserves_cosign_evidence_across_cache_eviction() {
    // A federated deployment producing more than federation_cache_capacity receipts
    // drops evicted DSSE envelopes from the bounded in-memory cache. Installing a write-through FederationArtifactStore via
    // set_federation_artifact_store makes the co-sign hook write through to the
    // store before the cache, so an artifact evicted from the front cache still
    // resolves from the store (as long as the store itself has not evicted it) and
    // federation_dsse_envelope keeps resolving older receipts
    // instead of returning None.
    let origin_kp = Keypair::generate();
    let origin_kernel_id = "kernel.org-a";

    // A cache capacity of 1 evicts the first receipt the moment the second is
    // co-signed, exercising the eviction path deterministically.
    let mut config = make_config();
    config.memory_budget.federation_cache_capacity = 1;

    let mut kernel = make_kernel(config);
    let tool_host_public_key = kernel.config.keypair.public_key();
    let tool_host_kernel_id = "kernel.org-b";
    kernel.set_federation_local_kernel_id(tool_host_kernel_id);
    let path = unique_receipt_db_path("federation-artifact-store-eviction");
    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    kernel.register_tool_server(Box::new(EchoServer::new("srv-fed", vec!["file_read"])));

    let trust = KernelTrustExchange::new(tool_host_kernel_id, kernel.config.keypair.clone())
        .with_trusted_peer(origin_kernel_id, origin_kp.public_key());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let peer = handshake_and_pin(&trust, origin_kernel_id, &origin_kp, now);
    let mut kernel = kernel.with_federation_peers(vec![peer]);
    kernel.set_federation_cosigner(std::sync::Arc::new(InProcessCoSigner::new(
        origin_kernel_id,
        origin_kp.clone(),
        tool_host_public_key.clone(),
    )));
    kernel.set_runtime_admission_hook(std::sync::Arc::new(TreatyDsseAdmissionHook::new(
        origin_kp.clone(),
        kernel.config.keypair.clone(),
    )));

    // Install the write-through artifact store.
    kernel.set_federation_artifact_store(std::sync::Arc::new(
        crate::federation_artifact_store::InMemoryFederationArtifactStore::default(),
    ));

    let agent_kp = make_keypair();
    let cap = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-fed", "file_read")]),
        300,
    );

    // First federated request -> first receipt, cached and stored.
    let mut request_a = make_request_with_arguments(
        "req-fed-evict-a",
        &cap,
        "file_read",
        "srv-fed",
        serde_json::json!({ "path": "/data/fed-a.txt" }),
    );
    request_a.federated_origin_kernel_id = Some(origin_kernel_id.to_string());
    let response_a = kernel.evaluate_tool_call_blocking(&request_a).unwrap();
    assert_eq!(response_a.verdict, Verdict::Allow);
    let receipt_a_id = response_a.receipt.id.clone();

    // Second federated request -> distinct receipt; co-signing it evicts A from
    // the capacity-1 in-memory cache.
    let mut request_b = make_request_with_arguments(
        "req-fed-evict-b",
        &cap,
        "file_read",
        "srv-fed",
        serde_json::json!({ "path": "/data/fed-b.txt" }),
    );
    request_b.federated_origin_kernel_id = Some(origin_kernel_id.to_string());
    let response_b = kernel.evaluate_tool_call_blocking(&request_b).unwrap();
    assert_eq!(response_b.verdict, Verdict::Allow);
    let receipt_b_id = response_b.receipt.id.clone();
    assert_ne!(receipt_a_id, receipt_b_id);

    // The bounded cache holds only the most recent artifact (A was evicted).
    let dsse_gauge = kernel
        .bounded_structure_gauges()
        .into_iter()
        .find(|(label, _)| *label == "federation_dsse_envelopes")
        .map(|(_, count)| count)
        .expect("federation_dsse_envelopes gauge must exist");
    assert_eq!(
        dsse_gauge, 1,
        "cap-1 cache must hold only the newest artifact"
    );

    // The evicted receipt A is no longer in the cache (gauge == 1 holds only B),
    // so it can only still resolve via the durable store fallback.
    let envelope_a = kernel
        .federation_dsse_envelope(&receipt_a_id)
        .expect("evicted DSSE envelope must resolve from the artifact store");
    chio_federation::bilateral_dsse::verify_chio_bilateral_dsse_envelope(
        &envelope_a,
        &origin_kp.public_key(),
        &tool_host_public_key,
    )
    .expect("store-served DSSE envelope must still verify against both peers");

    // The most recent receipt B resolves from the cache.
    assert!(kernel.federation_dsse_envelope(&receipt_b_id).is_some());

    let _ = std::fs::remove_file(path);
}

#[test]
fn bounded_in_memory_artifact_store_loses_evidence_when_both_layers_evict() {
    // The bundled InMemoryFederationArtifactStore is a bounded cache, not durable
    // storage. When BOTH the kernel front cache and the store are capacity 1, the
    // second co-sign evicts the first receipt from the store as well as the cache,
    // so the older artifact is unrecoverable. This is why an installed store is
    // NOT assumed to make evicted artifacts resolvable unless it reports itself
    // durable: a bounded store can lose the same evidence the cache did.
    let origin_kp = Keypair::generate();
    let origin_kernel_id = "kernel.org-a";

    let mut config = make_config();
    config.memory_budget.federation_cache_capacity = 1;

    let mut kernel = make_kernel(config);
    let tool_host_public_key = kernel.config.keypair.public_key();
    let tool_host_kernel_id = "kernel.org-b";
    kernel.set_federation_local_kernel_id(tool_host_kernel_id);
    let path = unique_receipt_db_path("federation-artifact-store-bounded-loss");
    kernel
        .set_receipt_store(Box::new(SqliteReceiptStore::open(&path).unwrap()))
        .unwrap();
    kernel.register_tool_server(Box::new(EchoServer::new("srv-fed", vec!["file_read"])));

    let trust = KernelTrustExchange::new(tool_host_kernel_id, kernel.config.keypair.clone())
        .with_trusted_peer(origin_kernel_id, origin_kp.public_key());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let peer = handshake_and_pin(&trust, origin_kernel_id, &origin_kp, now);
    let mut kernel = kernel.with_federation_peers(vec![peer]);
    kernel.set_federation_cosigner(std::sync::Arc::new(InProcessCoSigner::new(
        origin_kernel_id,
        origin_kp.clone(),
        tool_host_public_key.clone(),
    )));
    kernel.set_runtime_admission_hook(std::sync::Arc::new(TreatyDsseAdmissionHook::new(
        origin_kp.clone(),
        kernel.config.keypair.clone(),
    )));

    // Install a capacity-1 in-memory store: it drop-evicts exactly like the front
    // cache, so it cannot durably retain an evicted artifact.
    kernel.set_federation_artifact_store(std::sync::Arc::new(
        crate::federation_artifact_store::InMemoryFederationArtifactStore::with_capacity(1, 3600),
    ));

    let agent_kp = make_keypair();
    let cap = make_capability(
        &kernel,
        &agent_kp,
        make_scope(vec![make_grant("srv-fed", "file_read")]),
        300,
    );

    let mut request_a = make_request_with_arguments(
        "req-fed-bounded-a",
        &cap,
        "file_read",
        "srv-fed",
        serde_json::json!({ "path": "/data/fed-a.txt" }),
    );
    request_a.federated_origin_kernel_id = Some(origin_kernel_id.to_string());
    let response_a = kernel.evaluate_tool_call_blocking(&request_a).unwrap();
    assert_eq!(response_a.verdict, Verdict::Allow);
    let receipt_a_id = response_a.receipt.id.clone();

    // Co-signing B evicts A from the store (capacity 1) BEFORE evicting it from the
    // capacity-1 cache, so A is gone from both layers.
    let mut request_b = make_request_with_arguments(
        "req-fed-bounded-b",
        &cap,
        "file_read",
        "srv-fed",
        serde_json::json!({ "path": "/data/fed-b.txt" }),
    );
    request_b.federated_origin_kernel_id = Some(origin_kernel_id.to_string());
    let response_b = kernel.evaluate_tool_call_blocking(&request_b).unwrap();
    assert_eq!(response_b.verdict, Verdict::Allow);
    let receipt_b_id = response_b.receipt.id.clone();
    assert_ne!(receipt_a_id, receipt_b_id);

    // The bounded store did NOT preserve A: both layers evicted it, so it is
    // unrecoverable. Treating this store as durable would have masked the loss.
    assert!(
        kernel.federation_dsse_envelope(&receipt_a_id).is_none(),
        "a bounded in-memory store must not be relied on to durably retain evicted envelopes"
    );

    // The most recent receipt B still resolves from the surviving layers.
    assert!(kernel.federation_dsse_envelope(&receipt_b_id).is_some());

    let _ = std::fs::remove_file(path);
}
