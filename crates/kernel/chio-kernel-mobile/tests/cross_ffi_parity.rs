#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Cross-FFI parity for the mobile and C++ bindings. Native browser drivers
//! must also share the process's replay destination registry.

mod support;

use std::ffi::CString;

use chio_core_types::capability::{
    attenuation::{
        compute_attenuation_witness, delegate, scope_hash, AttenuationProof, DelegationParent,
        ScopeHash,
    },
    features::{CapabilityNegotiation, AGGREGATE_INVOCATION_BUDGET, CUMULATIVE_APPROVAL_BUDGET},
    scope::{ChioScope, Constraint, MonetaryAmount, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenAttenuationBody, CapabilityTokenBody},
};
use chio_core_types::crypto::Keypair;
use chio_core_types::delegation_receipt::ScopeAttenuation;
use chio_core_types::{AuthorityRole, KeySet};
use chio_kernel_core::subject_proof::ProofReplayAuthority;
use chio_kernel_mobile::{ChioMobileError, PortableKernel};
use serde::Deserialize;
use serde_json::{json, Value};
use support::{authority, config, prove, signer};

const ISSUED_AT: u64 = 1_700_000_000;
const EXPIRES_AT: u64 = 5_000_000_000;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Deserialize)]
struct ParityCase {
    name: String,
    request_id: String,
    tool_name: String,
    server_id: String,
    arguments: serde_json::Value,
    expected_verdict: String,
}

fn echo_scope() -> ChioScope {
    ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv-a".into(),
            tool_name: "echo".into(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..Default::default()
    }
}

fn body(subject: &Keypair, issuer: &Keypair) -> CapabilityTokenBody {
    CapabilityTokenBody {
        id: "cap-cross-ffi".into(),
        issuer: issuer.public_key().id(),
        subject: subject.public_key().id(),
        scope: echo_scope(),
        issued_at: ISSUED_AT,
        expires_at: EXPIRES_AT,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    }
}

fn aggregate_peer() -> CapabilityNegotiation {
    let mut peer = CapabilityNegotiation::v1_default();
    peer.features
        .insert(AGGREGATE_INVOCATION_BUDGET.to_string(), true);
    peer
}

fn cumulative_peer() -> CapabilityNegotiation {
    let mut peer = CapabilityNegotiation::v1_default();
    peer.features
        .insert(CUMULATIVE_APPROVAL_BUDGET.to_string(), true);
    peer
}

struct Family {
    issuer: Keypair,
    subject: Keypair,
    root: CapabilityToken,
    child: CapabilityToken,
    wrong_root: CapabilityToken,
    pin: ScopeHash,
}

fn aggregate_family_fixture() -> TestResult<Family> {
    let issuer = Keypair::generate();
    let ca = signer(&issuer, AuthorityRole::Capability);
    let root_subject = Keypair::generate();
    let subject = Keypair::generate();
    let mut root_body = body(&root_subject, &issuer);
    root_body.id = "cap-cross-ffi-aggregate-root".into();
    root_body.scope.grants[0]
        .operations
        .push(Operation::Delegate);
    let policy = root_body.scope.clone();
    let pin = scope_hash(&policy)?;
    let root = CapabilityToken::sign_aggregate_family_root(root_body.clone(), 4, &ca)?;
    let mut child_body = body(&subject, &issuer);
    child_body.id = "cap-cross-ffi-aggregate-child".into();
    let receipt = delegate(
        DelegationParent {
            token: &root,
            issuer_key: &issuer.public_key(),
            trusted_scope_hash: &pin,
        },
        &child_body.scope,
        &signer(&root_subject, AuthorityRole::Subject),
        &subject.public_key(),
        ScopeAttenuation::empty(),
        ISSUED_AT + 1,
        [11_u8; 16],
    )?;
    child_body.issued_at = ISSUED_AT + 1;
    child_body.delegation_chain = receipt.complete_chain();
    child_body.aggregate_invocation_budget = root.aggregate_invocation_budget.clone();
    let proof = AttenuationProof {
        parent_scope_hash: pin.clone(),
        child_scope_hash: scope_hash(&child_body.scope)?,
        normalized_subset_proof: compute_attenuation_witness(&policy, &child_body.scope)?,
    };
    let child = CapabilityToken::sign_attenuated_with_keys(
        CapabilityTokenAttenuationBody {
            body: child_body,
            caveats: Vec::new(),
            scope_attenuations: Vec::new(),
            attenuation_proof: proof,
            budget_share_bps: None,
        },
        KeySet::from_untrusted_keys([root_subject.public_key()])?,
        &ca,
    )?;
    root_body.id = "cap-cross-ffi-aggregate-wrong-root".into();
    root_body.subject = Keypair::generate().public_key().id();
    let wrong_root = CapabilityToken::sign_aggregate_family_root(root_body, 4, &ca)?;
    Ok(Family {
        issuer,
        subject,
        root,
        child,
        wrong_root,
        pin,
    })
}

fn cumulative_family_fixture() -> TestResult<Family> {
    let issuer = Keypair::generate();
    let ca = signer(&issuer, AuthorityRole::Capability);
    let root_subject = Keypair::generate();
    let subject = Keypair::generate();
    let mut root_body = body(&root_subject, &issuer);
    root_body.id = "cap-cross-ffi-cumulative-root".into();
    root_body.scope.grants[0]
        .operations
        .push(Operation::Delegate);
    root_body.scope.grants[0]
        .constraints
        .push(cumulative_constraint(100, None));
    let root = CapabilityToken::sign_cumulative_approval_family_root(root_body.clone(), &ca)?;
    let binding = root
        .scope
        .grants
        .first()
        .and_then(|grant| grant.constraints.first())
        .and_then(Constraint::cumulative_approval_root_binding)
        .cloned()
        .ok_or_else(|| std::io::Error::other("cumulative root binding missing"))?;
    // Independent issuer policy is fixed at issuance, before selecting the
    // direct root to submit. Include the fresh CA binding for that family.
    let mut policy = root_body.scope.clone();
    policy.grants[0].constraints = vec![cumulative_constraint(100, Some(binding.clone()))];
    let pin = scope_hash(&policy)?;
    let issuer_key = issuer.public_key();
    let parent = DelegationParent {
        token: &root,
        issuer_key: &issuer_key,
        trusted_scope_hash: &pin,
    };
    let mut child_body = body(&subject, &issuer);
    child_body.id = "cap-cross-ffi-cumulative-child".into();
    child_body.scope.grants[0]
        .constraints
        .push(cumulative_constraint(80, Some(binding)));
    let receipt = delegate(
        parent,
        &child_body.scope,
        &signer(&root_subject, AuthorityRole::Subject),
        &subject.public_key(),
        ScopeAttenuation::empty(),
        ISSUED_AT + 1,
        [12_u8; 16],
    )?;
    child_body.issued_at = ISSUED_AT + 1;
    child_body.delegation_chain = receipt.complete_chain();
    let child = CapabilityToken::sign_cumulative_descendant(
        child_body,
        KeySet::from_untrusted_keys([root_subject.public_key()])?,
        parent,
        &ca,
    )?;
    root_body.id = "cap-cross-ffi-cumulative-wrong-root".into();
    root_body.subject = Keypair::generate().public_key().id();
    let wrong_root = CapabilityToken::sign_cumulative_approval_family_root(root_body, &ca)?;
    Ok(Family {
        issuer,
        subject,
        root,
        child,
        wrong_root,
        pin,
    })
}
fn cumulative_constraint(
    threshold_units: u64,
    root_binding: Option<
        chio_core_types::capability::cumulative_approval::CumulativeApprovalRootBinding,
    >,
) -> Constraint {
    Constraint::RequireCumulativeApprovalAbove {
        threshold: MonetaryAmount {
            units: threshold_units,
            currency: "USD".to_string(),
        },
        approval_budget_id: "budget-1".to_string(),
        approval_budget_epoch: 1,
        cumulative_approval_root_binding: root_binding.map(Box::new),
    }
}

fn parent_budget_snapshot(parent_id: &str) -> serde_json::Value {
    serde_json::json!({
        "parent_token_id": parent_id,
        "parent_share_bps": 10_000,
        "admitted_children": [],
    })
}

fn take_ffi_buffer(buffer: chio_cpp_kernel_ffi::ChioKernelFfiBuffer) -> String {
    let bytes = if buffer.len == 0 {
        Vec::new()
    } else {
        assert!(!buffer.ptr.is_null());
        // SAFETY: the ABI owns these bytes through the call to buffer_free below.
        unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len).to_vec() }
    };
    // SAFETY: each result buffer is returned exactly once to its allocating ABI.
    unsafe { chio_cpp_kernel_ffi::chio_kernel_buffer_free(buffer) };
    String::from_utf8(bytes).unwrap()
}

#[derive(Debug)]
struct CppHandle(*mut chio_cpp_kernel_ffi::ChioKernel);

impl CppHandle {
    fn new(config_json: &str) -> Result<Self, (i32, i32, String)> {
        let config = CString::new(config_json).unwrap();
        let mut raw = std::ptr::null_mut();
        // SAFETY: config is live and the output points to separate writable storage.
        let result = unsafe { chio_cpp_kernel_ffi::chio_kernel_new(config.as_ptr(), &mut raw) };
        let output = take_ffi_buffer(result.data);
        if result.status != chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_STATUS_OK {
            assert!(raw.is_null(), "failed construction published a handle");
            return Err((result.status, result.error_code, output));
        }
        assert!(!raw.is_null());
        assert_eq!(
            result.error_code,
            chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_ERROR_NONE,
            "{output}"
        );
        Ok(Self(raw))
    }
}

impl Drop for CppHandle {
    fn drop(&mut self) {
        // SAFETY: unique ownership from chio_kernel_new, no outstanding calls.
        unsafe { chio_cpp_kernel_ffi::chio_kernel_free(self.0) };
    }
}

fn replay_store_configs() -> [String; 3] {
    let issuer = Keypair::generate();
    let original = authority();
    let fresh = ProofReplayAuthority {
        destination_store_uuid: original.destination_store_uuid.clone(),
        dpop_authority_id: "rotated-authority".into(),
        expectation_id: "rotated-expectation".into(),
        proof_ttl_secs: 120,
        max_clock_skew_secs: 10,
    };
    let independent = authority();
    assert_ne!(
        original.destination_store_uuid,
        independent.destination_store_uuid
    );
    [original, fresh, independent].map(|domain| config(&issuer, &domain).to_string())
}

fn assert_cpp_store_busy(config_json: &str) {
    let (status, code, message) = CppHandle::new(config_json).unwrap_err();
    assert_eq!(status, chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_STATUS_ERROR);
    assert_eq!(
        code,
        chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_ERROR_INVALID_CONFIG
    );
    assert_eq!(message, "replay_store_in_use");
}

fn assert_mobile_store_busy(config_json: &str) {
    assert_eq!(
        PortableKernel::new(config_json.to_owned()).err(),
        Some(ChioMobileError::InvalidConfig {
            message: "replay_store_in_use".into(),
        })
    );
}

#[test]
fn native_browser_and_ffi_kernels_share_replay_destinations() {
    use chio_kernel_browser::PortableKernelCore;
    use chio_kernel_core::portable_config::KernelConfigJson;

    let [original, fresh, independent] = replay_store_configs();
    let browser = |input: &str| PortableKernelCore::new(KernelConfigJson::decode(input).unwrap());
    let first = browser(&original).unwrap();
    assert_mobile_store_busy(&original);
    assert_cpp_store_busy(&fresh);
    let other = PortableKernel::new(independent.clone()).unwrap();
    assert_eq!(
        browser(&independent).err().unwrap().code,
        "replay_store_in_use"
    );
    drop(first);

    let cpp = CppHandle::new(&fresh).unwrap();
    assert_eq!(
        browser(&original).err().unwrap().code,
        "replay_store_in_use"
    );
    assert_mobile_store_busy(&fresh);
    drop(cpp);
    drop(other);
    assert!(browser(&fresh).is_ok());
}

#[test]
fn mobile_replay_destination_excludes_cpp_until_drop() {
    let [original, fresh, independent] = replay_store_configs();
    let first = PortableKernel::new(original.clone()).unwrap();
    assert_cpp_store_busy(&original);
    assert_cpp_store_busy(&fresh);

    let other = CppHandle::new(&independent).unwrap();
    assert_mobile_store_busy(&independent);
    drop(other);
    assert_cpp_store_busy(&original);

    drop(first);
    let next = CppHandle::new(&fresh).unwrap();
    assert_mobile_store_busy(&original);
    drop(next);
}

#[test]
fn cpp_replay_destination_excludes_mobile_until_drop() {
    let [original, fresh, independent] = replay_store_configs();
    let first = CppHandle::new(&original).unwrap();
    assert_mobile_store_busy(&original);
    assert_mobile_store_busy(&fresh);

    let other = PortableKernel::new(independent.clone()).unwrap();
    assert_cpp_store_busy(&independent);
    drop(other);
    assert_mobile_store_busy(&original);

    drop(first);
    let next = PortableKernel::new(fresh).unwrap();
    assert_cpp_store_busy(&original);
    drop(next);
}

struct Pair {
    mobile: PortableKernel,
    cpp: CppHandle,
    mobile_domain: ProofReplayAuthority,
    cpp_domain: ProofReplayAuthority,
}

impl Pair {
    fn new(issuer: &Keypair) -> Self {
        let mobile_domain = authority();
        let cpp_domain = authority();
        assert_ne!(
            mobile_domain.destination_store_uuid,
            cpp_domain.destination_store_uuid
        );
        let mobile = PortableKernel::new(config(issuer, &mobile_domain).to_string()).unwrap();
        let cpp = CppHandle::new(&config(issuer, &cpp_domain).to_string()).unwrap();
        Self {
            mobile,
            cpp,
            mobile_domain,
            cpp_domain,
        }
    }

    fn evaluate(&self, mut envelope: serde_json::Value, subject: &Keypair) -> (String, String) {
        prove(&mut envelope, subject, &self.mobile_domain);
        let mobile = self.mobile.evaluate(envelope.to_string()).unwrap();
        prove(&mut envelope, subject, &self.cpp_domain);
        let (status, error_code, cpp) = self.cpp_evaluate(&envelope);
        assert_eq!(
            status,
            chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_STATUS_OK,
            "C ABI error {error_code}: {cpp}"
        );
        assert_eq!(error_code, chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_ERROR_NONE);
        (mobile, cpp)
    }

    fn cpp_evaluate(&self, envelope: &Value) -> (i32, i32, String) {
        let request = CString::new(envelope.to_string()).unwrap();
        // SAFETY: the pair owns the kernel and request is live across the call.
        let result =
            unsafe { chio_cpp_kernel_ffi::chio_kernel_evaluate_json(self.cpp.0, request.as_ptr()) };
        (
            result.status,
            result.error_code,
            take_ffi_buffer(result.data),
        )
    }

    fn cpp_verify_capability(&self, request_json: &str) -> TestResult<(i32, i32, String)> {
        let request = CString::new(request_json)?;
        // SAFETY: both the kernel and the C string are live across the call.
        let result = unsafe {
            chio_cpp_kernel_ffi::chio_kernel_verify_capability_with_context_json(
                self.cpp.0,
                request.as_ptr(),
            )
        };
        Ok((
            result.status,
            result.error_code,
            take_ffi_buffer(result.data),
        ))
    }
}

fn plain_context() -> TestResult<(Pair, Keypair, Value)> {
    let issuer = Keypair::generate();
    let subject = Keypair::generate();
    let token = CapabilityToken::sign(
        body(&subject, &issuer),
        &signer(&issuer, AuthorityRole::Capability),
    )?;
    let context = json!({
        "token": token,
        "capability_trust_roots": { (issuer.public_key().id().to_hex()): scope_hash(&echo_scope())? },
    });
    Ok((Pair::new(&issuer), subject, context))
}

fn proven_requests(arguments: Value) -> TestResult<(Pair, [Value; 2])> {
    let (pair, subject, context) = plain_context()?;
    let mut mobile = json!({
        "capability": context["token"],
        "capability_trust_roots": context["capability_trust_roots"],
        "request": {
            "request_id": "req-cross-ffi-shape",
            "tool_name": "echo",
            "server_id": "srv-a",
            "arguments": arguments,
        },
    });
    let mut cpp = mobile.clone();
    prove(&mut mobile, &subject, &pair.mobile_domain);
    prove(&mut cpp, &subject, &pair.cpp_domain);
    Ok((pair, [mobile, cpp]))
}

fn positional_peers() -> [Value; 3] {
    let peer = CapabilityNegotiation::t1_default();
    [
        json!([]),
        json!([peer.schema]),
        json!([peer.schema, peer.features]),
    ]
}

fn assert_invalid_json(mobile: ChioMobileError, (status, code, output): (i32, i32, String)) {
    assert!(
        matches!(mobile, ChioMobileError::InvalidJson { .. }),
        "{mobile}"
    );
    assert_eq!(
        status,
        chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_STATUS_ERROR,
        "{output}"
    );
    assert_eq!(
        code,
        chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_ERROR_INVALID_JSON,
        "{output}"
    );
}

// A malformed envelope must leave the original proof usable exactly once in
// its own replay domain. Never call Pair::evaluate here, as it re-signs.
fn assert_allowed_once(pair: &Pair, [mobile, cpp]: &[Value; 2]) -> TestResult {
    let verdict = pair.mobile.evaluate(mobile.to_string())?;
    let (status, code, output) = pair.cpp_evaluate(cpp);
    assert_eq!(
        status,
        chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_STATUS_OK,
        "{output}"
    );
    assert_eq!(code, chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_ERROR_NONE);
    assert_eq!(verdict, output);
    assert_eq!(serde_json::from_str::<Value>(&verdict)?["verdict"], "allow");

    let replay = pair.mobile.evaluate(mobile.to_string()).unwrap_err();
    assert!(
        matches!(&replay, ChioMobileError::SubjectProofRefused { message } if message.contains("Replayed")),
        "{replay}"
    );
    let (status, code, output) = pair.cpp_evaluate(cpp);
    assert_eq!(status, chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_STATUS_ERROR);
    assert_eq!(
        code,
        chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_ERROR_SUBJECT_PROOF_REFUSED
    );
    assert!(output.contains("Replayed"), "{output}");
    Ok(())
}

#[test]
fn mobile_and_cpp_reject_positional_peers_before_consuming_evaluation_proofs() -> TestResult {
    let (pair, mut valid) = proven_requests(json!({"msg": "hello"}))?;
    for request in &mut valid {
        request["peer_capabilities"] = json!(CapabilityNegotiation::t1_default());
    }
    for peer in positional_peers() {
        let mut invalid = valid.clone();
        for request in &mut invalid {
            request["peer_capabilities"] = peer.clone();
        }
        let [mobile, cpp] = invalid;
        assert_invalid_json(
            pair.mobile.evaluate(mobile.to_string()).unwrap_err(),
            pair.cpp_evaluate(&cpp),
        );
    }
    assert_allowed_once(&pair, &valid)
}

#[test]
fn mobile_and_cpp_require_arguments_before_consuming_evaluation_proofs() -> TestResult {
    // Explicit null is the exact value the former missing-field default supplied.
    let (pair, valid) = proven_requests(Value::Null)?;
    let mut invalid = valid.clone();
    for request in &mut invalid {
        assert_eq!(
            request["request"]
                .as_object_mut()
                .unwrap()
                .remove("arguments"),
            Some(Value::Null)
        );
    }
    let [mobile, cpp] = invalid;
    assert_invalid_json(
        pair.mobile.evaluate(mobile.to_string()).unwrap_err(),
        pair.cpp_evaluate(&cpp),
    );
    assert_allowed_once(&pair, &valid)
}

#[test]
fn mobile_and_cpp_reject_positional_peers_in_contextual_verification() -> TestResult {
    let (pair, subject, context) = plain_context()?;
    for peer in positional_peers() {
        let mut invalid = context.clone();
        invalid["peer_capabilities"] = peer;
        let request = invalid.to_string();
        assert_invalid_json(
            pair.mobile
                .verify_capability_with_context(request.clone())
                .unwrap_err(),
            pair.cpp_verify_capability(&request)?,
        );
    }

    let mut explicit = context.clone();
    explicit["peer_capabilities"] = json!(CapabilityNegotiation::t1_default());
    for valid in [context, explicit] {
        let request = valid.to_string();
        let mobile = pair
            .mobile
            .verify_capability_with_context(request.clone())?;
        assert_eq!(mobile.id, valid["token"]["id"]);
        assert_eq!(mobile.subject_key_id, subject.public_key().id().to_hex());
        let (status, code, output) = pair.cpp_verify_capability(&request)?;
        assert_eq!(
            status,
            chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_STATUS_OK,
            "{output}"
        );
        assert_eq!(code, chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_ERROR_NONE);
        let cpp: Value = serde_json::from_str(&output)?;
        assert_eq!(cpp["id"], mobile.id);
        assert_eq!(cpp["subject_key_id"], mobile.subject_key_id);
        assert_eq!(cpp["issuer_key_id"], mobile.issuer_key_id);
    }
    Ok(())
}

#[test]
fn mobile_uniffi_and_cpp_c_abi_return_byte_equal_verdicts() {
    let cases: Vec<ParityCase> =
        serde_json::from_str(include_str!("fixtures/parity/evaluate_cases.json")).unwrap();
    let subject = Keypair::generate();
    let issuer = Keypair::generate();
    let pair = Pair::new(&issuer);
    let pin = scope_hash(&echo_scope()).unwrap();
    let capability = CapabilityToken::sign(
        body(&subject, &issuer),
        &signer(&issuer, AuthorityRole::Capability),
    )
    .unwrap();

    for case in cases {
        let envelope = serde_json::json!({
            "capability": capability,
            "capability_trust_roots": { (issuer.public_key().id().to_hex()): pin },
            "request": {
                "request_id": case.request_id,
                "tool_name": case.tool_name,
                "server_id": case.server_id,
                "arguments": case.arguments,
            },
        });
        let (mobile, cpp) = pair.evaluate(envelope, &subject);

        assert_eq!(
            mobile.as_bytes(),
            cpp.as_bytes(),
            "{} verdict JSON differed between mobile UniFFI and C ABI",
            case.name
        );

        let verdict: serde_json::Value = serde_json::from_str(&mobile).unwrap();
        assert_eq!(
            verdict["verdict"], case.expected_verdict,
            "{} expected verdict mismatch",
            case.name
        );
    }
}

#[test]
fn mobile_and_cpp_enforce_negotiated_aggregate_root_evidence() -> TestResult {
    let Family {
        issuer,
        subject,
        root,
        child,
        wrong_root,
        pin,
    } = aggregate_family_fixture()?;
    let pair = Pair::new(&issuer);
    let verify_request = |direct_root_capability: Option<&CapabilityToken>| {
        serde_json::json!({
            "token": child,
            "capability_trust_roots": { (issuer.public_key().id().to_hex()): pin },

            "peer_capabilities": aggregate_peer(),
            "direct_root_capability": direct_root_capability,
            "parent_budget_snapshots": [parent_budget_snapshot(&root.id)],
        })
        .to_string()
    };

    let valid_request = verify_request(Some(&root));
    let mobile_verified = pair
        .mobile
        .verify_capability_with_context(valid_request.clone())?;
    assert_eq!(mobile_verified.id, child.id);
    let (status, error_code, output) = pair.cpp_verify_capability(&valid_request)?;
    assert_eq!(status, chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_STATUS_OK);
    assert_eq!(error_code, chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_ERROR_NONE);
    let cpp_verified: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(cpp_verified["id"], child.id);
    assert_eq!(
        cpp_verified["subject_key_id"],
        mobile_verified.subject_key_id
    );
    assert_eq!(cpp_verified["issuer_key_id"], mobile_verified.issuer_key_id);

    let missing_request = verify_request(None);
    let mobile_missing = match pair
        .mobile
        .verify_capability_with_context(missing_request.clone())
    {
        Err(error) => error,
        Ok(_) => {
            return Err(std::io::Error::other(
                "mobile accepted delegated aggregate budget without root evidence",
            )
            .into());
        }
    };
    assert!(mobile_missing.to_string().contains("direct-root"));
    let (status, error_code, output) = pair.cpp_verify_capability(&missing_request)?;
    assert_eq!(status, chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_STATUS_ERROR);
    assert_eq!(
        error_code,
        chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_ERROR_INVALID_CAPABILITY
    );
    assert!(output.contains("direct-root"));

    let mismatch_request = verify_request(Some(&wrong_root));
    let mobile_mismatch = match pair
        .mobile
        .verify_capability_with_context(mismatch_request.clone())
    {
        Err(error) => error,
        Ok(_) => {
            return Err(std::io::Error::other(
                "mobile accepted mismatched aggregate root evidence",
            )
            .into());
        }
    };
    assert!(mobile_mismatch
        .to_string()
        .contains("does not originate from the authenticated root"));
    let (status, error_code, output) = pair.cpp_verify_capability(&mismatch_request)?;
    assert_eq!(status, chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_STATUS_ERROR);
    assert_eq!(
        error_code,
        chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_ERROR_INVALID_CAPABILITY
    );
    assert!(output.contains("does not originate from the authenticated root"));

    let evaluation_request = serde_json::json!({
        "capability": child,
        "capability_trust_roots": { (issuer.public_key().id().to_hex()): pin },
        "request": {
            "request_id": "req-cross-ffi-aggregate",
            "tool_name": "echo",
            "server_id": "srv-a",

            "arguments": {"msg": "hello"},
        },

        "peer_capabilities": aggregate_peer(),
        "direct_root_capability": root,
        "parent_budget_snapshots": [parent_budget_snapshot("cap-cross-ffi-aggregate-root")],
    });
    let (mobile, cpp) = pair.evaluate(evaluation_request, &subject);
    assert_eq!(mobile, cpp);
    let verdict: serde_json::Value = serde_json::from_str(&mobile)?;
    assert_eq!(verdict["verdict"], "deny");
    assert!(verdict["reason"]
        .as_str()
        .is_some_and(|reason| reason.contains(
            "capability feature unsupported on this runtime: aggregate invocation enforcement"
        )));
    Ok(())
}

#[test]
fn mobile_and_cpp_enforce_negotiated_cumulative_root_evidence() -> TestResult {
    let Family {
        issuer,
        subject,
        root,
        child,
        wrong_root,
        pin,
    } = cumulative_family_fixture()?;
    let pair = Pair::new(&issuer);
    let verify_request = |direct_root_capability: Option<&CapabilityToken>| {
        serde_json::json!({
            "token": child,
            "capability_trust_roots": { (issuer.public_key().id().to_hex()): pin },

            "peer_capabilities": cumulative_peer(),
            "direct_root_capability": direct_root_capability,
            "parent_budget_snapshots": [parent_budget_snapshot(&root.id)],
        })
        .to_string()
    };

    let valid_request = verify_request(Some(&root));
    let mobile_verified = pair
        .mobile
        .verify_capability_with_context(valid_request.clone())?;
    assert_eq!(mobile_verified.id, child.id);
    let (status, error_code, output) = pair.cpp_verify_capability(&valid_request)?;
    assert_eq!(status, chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_STATUS_OK);
    assert_eq!(error_code, chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_ERROR_NONE);
    let cpp_verified: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(cpp_verified["id"], child.id);
    assert_eq!(
        cpp_verified["subject_key_id"],
        mobile_verified.subject_key_id
    );
    assert_eq!(cpp_verified["issuer_key_id"], mobile_verified.issuer_key_id);

    for (supplied_root, expected) in [
        (None, "direct-root"),
        (
            Some(&wrong_root),
            "does not originate from the authenticated root",
        ),
    ] {
        let request = verify_request(supplied_root);
        let mobile_error = match pair.mobile.verify_capability_with_context(request.clone()) {
            Err(error) => error,
            Ok(_) => {
                return Err(std::io::Error::other(
                    "mobile accepted invalid cumulative root evidence",
                )
                .into());
            }
        };
        assert!(
            mobile_error.to_string().contains(expected),
            "{mobile_error}"
        );

        let (status, error_code, output) = pair.cpp_verify_capability(&request)?;
        assert_eq!(status, chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_STATUS_ERROR);
        assert_eq!(
            error_code,
            chio_cpp_kernel_ffi::CHIO_KERNEL_FFI_ERROR_INVALID_CAPABILITY
        );
        assert!(output.contains(expected), "{output}");
    }

    for (name, supplied_root, expected) in [
        (
            "valid",
            Some(&root),
            "capability feature unsupported on this runtime: cumulative approval enforcement",
        ),
        ("missing", None, "direct-root"),
        (
            "mismatched",
            Some(&wrong_root),
            "does not originate from the authenticated root",
        ),
    ] {
        let evaluation_request = serde_json::json!({
            "capability": child,
            "capability_trust_roots": { (issuer.public_key().id().to_hex()): pin },
            "request": {
                "request_id": format!("req-cross-ffi-cumulative-{name}"),
                "tool_name": "echo",
                "server_id": "srv-a",

                "arguments": {"msg": "hello"},
            },

            "peer_capabilities": cumulative_peer(),
            "direct_root_capability": supplied_root,
            "parent_budget_snapshots": [parent_budget_snapshot(&root.id)],
        });
        let (mobile, cpp) = pair.evaluate(evaluation_request, &subject);
        assert_eq!(mobile, cpp, "{name}");
        let verdict: serde_json::Value = serde_json::from_str(&mobile)?;
        assert_eq!(verdict["verdict"], "deny", "{name}");
        let reason = verdict["reason"].as_str().unwrap_or_default();
        assert!(reason.contains(expected), "{name}: {reason}");
    }
    Ok(())
}
