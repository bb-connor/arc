use super::*;
use base64ct::{Base64UrlUnpadded, Encoding};
use chio_core_types::canonical_json_bytes;
use chio_core_types::capability::{
    attenuation::{scope_hash, DelegationLink, DelegationLinkBody},
    scope::{ChioScope, MonetaryAmount, Operation},
    token::CapabilityTokenBody,
};
use chio_core_types::crypto::{sha256_hex, sign_wrapped, KeySet};
use chio_core_types::receipt::{
    body::ChioReceipt,
    decision::{Decision, ToolCallAction},
    kinds::TrustLevel,
};
use chio_kernel_core::{
    subject_proof::{DpopProof, DpopProofBody, ProofReplayAuthority, CHIO_DPOP_PROOF_SCHEMA},
    FixedClock,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::sync::atomic::{AtomicU64, Ordering};

const NONCE: &str = "nonce-0000000001";

fn role(key: &Keypair, role: AuthorityRole) -> RoleSigner {
    RoleSigner::new(role, Arc::new(key.clone()))
}

const ISSUED_AT: u64 = 1_700_000_000;
const EXPIRES_AT: u64 = 1_700_100_000;

fn make_capability_at(
    subject: &Keypair,
    issuer: &Keypair,
    issued_at: u64,
    expires_at: u64,
) -> CapabilityToken {
    let scope = ChioScope {
        grants: vec![ToolGrant {
            server_id: "srv-a".to_string(),
            tool_name: "echo".to_string(),
            operations: vec![Operation::Invoke, Operation::Delegate],
            constraints: vec![],
            max_invocations: None,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        resource_grants: vec![],
        prompt_grants: vec![],
    };
    let body = CapabilityTokenBody {
        id: "cap-1".to_string(),
        issuer: issuer.public_key().id(),
        subject: subject.public_key().id(),
        scope,
        issued_at,
        expires_at,
        delegation_chain: vec![],
        aggregate_invocation_budget: None,
    };
    CapabilityToken::sign(body, &role(issuer, AuthorityRole::Capability)).unwrap()
}

fn make_delegated_capability(
    id: &str,
    parent_id: &str,
    subject: &Keypair,
    issuer: &Keypair,
) -> CapabilityToken {
    let mut body = make_capability_at(subject, issuer, ISSUED_AT, EXPIRES_AT).body();
    let delegator = Keypair::from_seed(&[3; 32]);
    body.id = id.to_string();
    body.delegation_chain = vec![DelegationLink::sign(
        DelegationLinkBody {
            capability_id: parent_id.to_string(),
            delegator: delegator.public_key().id(),
            delegatee: subject.public_key().id(),
            attenuations: vec![],
            timestamp: ISSUED_AT,
            scope_hash: scope_hash(&body.scope).unwrap(),
            aggregate_budget: None,
            cumulative_approval: None,
        },
        &role(&delegator, AuthorityRole::Subject),
    )
    .unwrap()];
    CapabilityToken::sign_with_keys(
        body,
        KeySet::from_untrusted_keys([delegator.public_key()]).unwrap(),
        &role(issuer, AuthorityRole::Capability),
    )
    .unwrap()
}

fn parent_budget_snapshot(parent_id: &str) -> serde_json::Value {
    json!({
        "parent_token_id": parent_id,
        "parent_share_bps": 10_000,
        "admitted_children": [],
    })
}

fn oversubscribed_budget_snapshot(parent_id: &str) -> serde_json::Value {
    json!({
        "parent_token_id": parent_id,
        "parent_share_bps": 10_000,
        "admitted_children": [
            {
                "child_token_id": "cap-sibling",
                "share_bps": 1,
            }
        ],
    })
}

#[test]
fn seed_budget_registry_rejects_blank_parent_token_id() {
    let snapshot = ParentBudgetSnapshot {
        parent_token_id: " ".to_string(),
        parent_share_bps: 10_000,
        admitted_children: Vec::new(),
    };
    let mut registry = InMemoryBudgetRegistry::new();

    let error = seed_budget_registry(&mut registry, &[JsonObject(snapshot)]).unwrap_err();

    match error {
        KernelFfiError::InvalidCapability(message) => {
            assert!(message.contains("parent_token_id"));
        }
        other => panic!("expected InvalidCapability, got {other:?}"),
    }
}

fn authority() -> ProofReplayAuthority {
    static STORE: AtomicU64 = AtomicU64::new(1);
    ProofReplayAuthority {
        destination_store_uuid: format!("cpp-{}", STORE.fetch_add(1, Ordering::Relaxed)),
        dpop_authority_id: "host".into(),
        expectation_id: "invoke".into(),
        proof_ttl_secs: 300,
        max_clock_skew_secs: 30,
    }
}

fn config(issuer: &PublicKey, domain: &ProofReplayAuthority, capacity: usize) -> Value {
    json!({
        "capability_issuers": [issuer.to_text()],
        "proof_replay_authority": domain,
        "proof_nonce_capacity": capacity,
    })
}

#[derive(Debug)]
struct Output {
    status: i32,
    code: i32,
    text: String,
}

impl Output {
    fn take(result: ChioKernelFfiResult) -> Self {
        let bytes = if result.data.len == 0 {
            Vec::new()
        } else {
            assert!(!result.data.ptr.is_null());
            // SAFETY: the result owns this initialized buffer until the release below.
            unsafe { std::slice::from_raw_parts(result.data.ptr, result.data.len) }.to_vec()
        };
        // SAFETY: transfer the unmodified buffer back once after copying its bytes.
        unsafe { chio_kernel_buffer_free(result.data) };
        Self {
            status: result.status,
            code: result.error_code,
            text: String::from_utf8(bytes).unwrap(),
        }
    }

    fn success(self) -> Value {
        assert_eq!((self.status, self.code), (0, 0), "{self:?}");
        serde_json::from_str(&self.text).unwrap()
    }

    fn error(self, code: i32) -> String {
        assert_eq!(
            (self.status, self.code),
            (CHIO_KERNEL_FFI_STATUS_ERROR, code),
            "{self:?}"
        );
        self.text
    }

    fn null_argument(self) {
        assert_eq!(
            (self.status, self.code),
            (
                CHIO_KERNEL_FFI_STATUS_NULL_ARGUMENT,
                CHIO_KERNEL_FFI_ERROR_INTERNAL
            ),
            "{self:?}"
        );
    }
}

fn construct(config: &Value) -> (Output, *mut ChioKernel) {
    let text = CString::new(config.to_string()).unwrap();
    let mut out = ptr::null_mut();
    // SAFETY: the string and independent pointer storage are live through the call.
    let result = unsafe { chio_kernel_new(text.as_ptr(), &mut out) };
    assert_eq!(out.is_null(), result.status != CHIO_KERNEL_FFI_STATUS_OK);
    (Output::take(result), out)
}

type OperationFn = unsafe extern "C" fn(*const ChioKernel, *const c_char) -> ChioKernelFfiResult;
const OPERATIONS: [OperationFn; 3] = [
    chio_kernel_evaluate_json,
    chio_kernel_verify_capability_json,
    chio_kernel_verify_capability_with_context_json,
];

fn context(token: &CapabilityToken) -> Value {
    json!({
        "token": token,
        "capability_trust_roots": {(token.issuer.to_hex()): scope_hash(&token.scope).unwrap()},
    })
}

struct Fixture {
    issuer: Keypair,
    subject: Keypair,
    token: CapabilityToken,
    domain: ProofReplayAuthority,
    kernel: ChioKernel,
    now: u64,
}

impl Fixture {
    fn new() -> Self {
        Self::at(ISSUED_AT, EXPIRES_AT, ISSUED_AT + 1, 4)
    }

    fn at(start: u64, end: u64, now: u64, capacity: usize) -> Self {
        let issuer = Keypair::from_seed(&[1; 32]);
        let subject = Keypair::from_seed(&[2; 32]);
        let token = make_capability_at(&subject, &issuer, start, end);
        let domain = authority();
        let config = config(&issuer.public_key(), &domain, capacity);
        let kernel =
            ChioKernel::with_clock(&config.to_string(), Arc::new(FixedClock::new(now))).unwrap();
        Self {
            issuer,
            subject,
            token,
            domain,
            kernel,
            now,
        }
    }

    fn proof(
        &self,
        token: &CapabilityToken,
        request: &Value,
        signer: &Keypair,
        nonce: &str,
    ) -> String {
        let body = DpopProofBody {
            schema: CHIO_DPOP_PROOF_SCHEMA.into(),
            replay_authority: self.domain.clone(),
            capability_id: token.id.clone(),
            tool_server: request["server_id"].as_str().unwrap().into(),
            tool_name: request["tool_name"].as_str().unwrap().into(),
            action_hash: sha256_hex(&canonical_json_bytes(&request["arguments"]).unwrap()),
            nonce: nonce.into(),
            // Proof issuance must be strictly later than construction.
            issued_at: self.now + 1,
            agent_key_id: self.subject.public_key().id(),
        };
        let signature = sign_wrapped(
            &role(signer, AuthorityRole::Subject),
            CHIO_DPOP_PROOF_SCHEMA,
            &body,
        )
        .unwrap()
        .0
        .signature;
        Base64UrlUnpadded::encode_string(
            &canonical_json_bytes(&DpopProof { body, signature }).unwrap(),
        )
    }

    fn envelope_for(&self, token: &CapabilityToken, tool: &str, args: Value, nonce: &str) -> Value {
        let request = json!({"request_id": "req-1", "server_id": "srv-a", "tool_name": tool, "arguments": args});
        let proof = self.proof(token, &request, &self.subject, nonce);
        json!({
            "capability": token,
            "request": request,
            "subject_key": self.subject.public_key().to_text(),
            "caller_proof": proof,
            "capability_trust_roots": {(token.issuer.to_hex()): scope_hash(&token.scope).unwrap()},
        })
    }

    fn envelope(&self) -> Value {
        self.envelope_for(&self.token, "echo", json!({"msg": "hello"}), NONCE)
    }

    fn delegated(&self, evaluate: bool, snapshot: Value) -> Value {
        let token =
            make_delegated_capability("cap-child", "cap-parent", &self.subject, &self.issuer);
        let mut input = if evaluate {
            self.envelope_for(&token, "echo", json!({}), NONCE)
        } else {
            context(&token)
        };
        input["parent_budget_snapshots"] = json!([snapshot]);
        input
    }

    fn call(&self, operation: OperationFn, text: &str) -> Output {
        let text = CString::new(text).unwrap();
        // SAFETY: the handle and text stay alive for the full call.
        Output::take(unsafe { operation(&self.kernel, text.as_ptr()) })
    }

    fn evaluate(&self, input: &Value) -> Output {
        self.call(chio_kernel_evaluate_json, &input.to_string())
    }

    fn inspect(&self) -> Output {
        self.call(
            chio_kernel_verify_capability_json,
            &serde_json::to_string(&self.token).unwrap(),
        )
    }

    fn verify(&self, input: &Value) -> Output {
        self.call(
            chio_kernel_verify_capability_with_context_json,
            &input.to_string(),
        )
    }
}

#[test]
fn fixed_clock_helpers_preserve_epoch_zero_and_negative_sentinel() {
    let f = Fixture::at(0, 10, 0, 1);
    assert_eq!(f.kernel.clock.unix_millis().unwrap().as_secs(), 0);
    let mut env = f.envelope();
    env["now_secs"] = json!(-1);
    f.evaluate(&env).error(CHIO_KERNEL_FFI_ERROR_INVALID_JSON);
}

#[test]
fn evaluate_allows_matching_capability() {
    let f = Fixture::new();
    let value = f.evaluate(&f.envelope()).success();
    assert_eq!(value["verdict"], "allow");
    assert_eq!(value["matched_grant_index"], 0);
}

#[test]
fn evaluate_rejects_unsupported_authorization_extensions() {
    let f = Fixture::new();
    let mut input = f.envelope();
    input["request"]["threshold_approval_proposal"] = json!({"opaque": true});
    assert!(f
        .evaluate(&input)
        .error(3)
        .contains("cannot authenticate governed approvals"));
}

#[test]
fn evaluate_rejects_unnegotiated_approval_set_proposal_and_governed_intent() {
    let f = Fixture::new();
    let input = f.envelope();
    for field in [
        "approval_tokens",
        "threshold_approval_proposal",
        "governed_intent",
        "approval_token",
        "supplemental_authorization",
    ] {
        let mut changed = input.clone();
        changed["request"][field] = if field == "approval_tokens" {
            json!([{"artifact":"one"}, {"artifact":"two"}])
        } else {
            json!({"artifact":field})
        };
        assert!(
            f.evaluate(&changed)
                .error(3)
                .contains("cannot authenticate governed approvals"),
            "{field}"
        );
    }
    assert_eq!(f.evaluate(&input).success()["verdict"], "allow");
}

#[test]
fn evaluate_allows_delegated_token_with_parent_budget_snapshot() {
    let f = Fixture::new();
    let input = f.delegated(true, parent_budget_snapshot("cap-parent"));
    let result = f.evaluate(&input).success();
    assert_eq!(result["verdict"], "allow");
    assert_eq!(result["matched_grant_index"], 0);
}

#[test]
fn evaluate_rejects_oversubscribed_delegated_sibling() {
    let f = Fixture::new();
    let input = f.delegated(true, oversubscribed_budget_snapshot("cap-parent"));
    let result = f.evaluate(&input).success();
    assert_eq!(result["verdict"], "deny");
    assert!(result["reason"]
        .as_str()
        .unwrap()
        .contains("budget split rejected"));
}

#[test]
fn evaluate_honors_epoch_zero_clock() {
    let f = Fixture::at(0, 10, 0, 1);
    assert_eq!(f.evaluate(&f.envelope()).success()["verdict"], "allow");
}

#[test]
fn evaluate_checks_seconds_to_milliseconds_at_the_clock_boundary() {
    let maximum_seconds = u64::MAX / 1_000;
    assert_eq!(
        FixedClock::new(maximum_seconds)
            .unix_millis()
            .unwrap()
            .as_secs(),
        maximum_seconds
    );
    // The signed JSON integer limit is lower than the clock's upper bound.
    let mut f = Fixture::at(0, (1 << 53) - 1, (1 << 53) - 3, 1);
    let input = f.envelope();
    assert_eq!(f.evaluate(&input).success()["verdict"], "allow");
    for now in [maximum_seconds + 1, 1 << 63, u64::MAX] {
        let clock = FixedClock::new(now);
        let reason = clock.unix_millis().unwrap_err().to_string();
        f.kernel.clock = Arc::new(clock);
        let result = f.evaluate(&input).success();
        assert_eq!(result["verdict"], "deny");
        assert!(result["reason"].as_str().unwrap().contains(&reason));
    }
}

#[test]
fn verify_capability_honors_epoch_zero_clock() {
    let f = Fixture::at(0, 10, 0, 1);
    let value = f.inspect().success();
    assert_eq!(value["id"], "cap-1");
    assert_eq!(value["evaluated_at"], 0);
    assert_eq!(value["issued_at"], 0);
    assert_eq!(value["expires_at"], 10);
}

#[test]
fn verify_capability_context_allows_delegated_token_with_parent_budget_snapshot() {
    let f = Fixture::new();
    let input = f.delegated(false, parent_budget_snapshot("cap-parent"));
    let result = f.verify(&input).success();
    assert_eq!(result["id"], "cap-child");
    assert_eq!(
        result["subject_key_id"],
        f.subject.public_key().id().to_hex()
    );
}

#[test]
fn verify_capability_context_rejects_oversubscribed_delegated_sibling() {
    let f = Fixture::new();
    let input = f.delegated(false, oversubscribed_budget_snapshot("cap-parent"));
    assert!(f
        .verify(&input)
        .error(3)
        .contains("sibling-sum budget split"));
}

#[test]
fn verify_capability_context_rejects_malformed_trust_root_issuer() {
    let f = Fixture::new();
    let mut input = context(&f.token);
    input["capability_trust_roots"] = json!({"not-a-key-id": "scope-hash"});
    assert!(f
        .verify(&input)
        .error(2)
        .contains("capability trust root issuer"));
}

#[test]
fn evaluate_rejects_empty_trust_root_scope_hash() {
    let f = Fixture::new();
    let mut input = f.envelope();
    input["capability_trust_roots"] = json!({(f.token.issuer.to_hex()): ""});
    assert!(f.evaluate(&input).error(3).contains("scope_hash"));
}

#[test]
fn missing_or_mismatched_host_scope_never_consumes_the_proof() {
    let f = Fixture::new();
    let input = f.envelope();
    for roots in [
        json!({}),
        json!({(f.token.issuer.to_hex()): "0".repeat(64)}),
    ] {
        let mut changed = input.clone();
        changed["capability_trust_roots"] = roots;
        assert_eq!(f.evaluate(&changed).success()["verdict"], "deny");
        let mut inspect = context(&f.token);
        inspect["capability_trust_roots"] = changed["capability_trust_roots"].clone();
        f.verify(&inspect).error(3);
    }
    assert_eq!(f.evaluate(&input).success()["verdict"], "allow");
}

#[test]
fn verify_capability_uses_supplied_time_for_expiration() {
    let f = Fixture::at(0, 10, 11, 1);
    assert!(f.inspect().error(3).contains("expired"));
}

#[test]
fn evaluate_denies_out_of_scope_tool() {
    let f = Fixture::new();
    let input = f.envelope_for(&f.token, "delete-all", json!({}), NONCE);
    let value = f.evaluate(&input).success();
    assert_eq!(value["verdict"], "deny");
    assert!(value["reason"]
        .as_str()
        .unwrap()
        .contains("not in capability scope"));
}

#[test]
fn evaluate_reports_invalid_json() {
    let f = Fixture::new();
    f.call(chio_kernel_evaluate_json, "{not-json").error(1);
}

#[test]
fn evaluate_without_subject_proof_is_refused() {
    let f = Fixture::new();
    let input = f.envelope();
    for field in ["subject_key", "caller_proof"] {
        let mut changed = input.clone();
        changed.as_object_mut().unwrap().remove(field);
        assert_eq!(f.evaluate(&changed).error(8), "subject_proof_required");
    }
    assert_eq!(f.evaluate(&input).success()["verdict"], "allow");
}

#[test]
fn subject_proof_under_another_key_is_refused() {
    let f = Fixture::new();
    let input = f.envelope();
    let other = Keypair::from_seed(&[4; 32]);
    let mut changed = input.clone();
    changed["caller_proof"] = json!(f.proof(&f.token, &input["request"], &other, NONCE));
    assert!(f.evaluate(&changed).error(8).contains("Signature"));
    changed["subject_key"] = json!(other.public_key().to_text());
    assert!(f.evaluate(&changed).error(8).contains("SignerNotSubject"));
    assert_eq!(f.evaluate(&input).success()["verdict"], "allow");
}

#[test]
fn replayed_subject_proof_is_refused() {
    let f = Fixture::new();
    let input = f.envelope();
    assert_eq!(f.evaluate(&input).success()["verdict"], "allow");
    assert!(f.evaluate(&input).error(8).contains("Replayed"));
}

#[test]
fn subject_proof_for_another_request_is_refused() {
    let f = Fixture::new();
    let input = f.envelope();
    for (name, value) in [
        ("server_id", json!("srv-b")),
        ("tool_name", json!("other")),
        ("arguments", json!({"msg": "other"})),
    ] {
        let mut changed = input.clone();
        changed["request"][name] = value;
        assert!(f.evaluate(&changed).error(8).contains("Binding"), "{name}");
    }
    assert_eq!(f.evaluate(&input).success()["verdict"], "allow");
}

#[test]
fn subject_proof_for_another_replay_authority_is_refused() {
    let f = Fixture::new();
    let other = Fixture::new();
    let input = f.envelope();
    assert!(other.evaluate(&input).error(8).contains("Binding"));
    assert_eq!(
        other.evaluate(&other.envelope()).success()["verdict"],
        "allow"
    );
}

#[test]
fn subject_proof_for_an_untrusted_capability_burns_no_nonce() {
    let f = Fixture::new();
    let input = f.envelope();
    let mut changed = input.clone();
    let other = Keypair::from_seed(&[4; 32]);
    let untrusted = make_capability_at(&f.subject, &other, ISSUED_AT, EXPIRES_AT);
    changed["capability"] = json!(untrusted);
    changed["capability_trust_roots"] = context(&untrusted)["capability_trust_roots"].clone();
    let result = f.evaluate(&changed).success();
    assert_eq!(result["verdict"], "deny");
    assert!(result["reason"]
        .as_str()
        .unwrap()
        .contains("not a trusted CA"));
    assert_eq!(f.evaluate(&input).success()["verdict"], "allow");
}

#[test]
fn full_proof_store_fails_closed() {
    let f = Fixture::at(ISSUED_AT, EXPIRES_AT, ISSUED_AT + 1, 1);
    let input = f.envelope();
    let next = f.envelope_for(&f.token, "echo", json!({}), "nonce-0000000002");
    assert_eq!(f.evaluate(&input).success()["verdict"], "allow");
    assert_eq!(f.evaluate(&next).error(9), "proof_store_unavailable");
    assert!(f.evaluate(&input).error(8).contains("Replayed"));
}

#[test]
fn request_naming_agent_id_is_refused() {
    let f = Fixture::new();
    let mut input = f.envelope();
    input["request"]["agent_id"] = json!(f.token.subject.to_hex());
    f.evaluate(&input).error(1);
}

#[test]
fn malformed_pk1_across_the_binding_is_refused_without_panicking() {
    let f = Fixture::new();
    let input = f.envelope();
    let key = f.subject.public_key();
    let valid = key.to_text();
    let mut broken = valid.clone();
    broken.replace_range(4..6, "é");
    for bad in [
        String::new(),
        valid[..valid.len() - 1].to_string(),
        format!("{valid}A"),
        valid.replacen("pk1.", "pk2.", 1),
        valid.replacen("pk1.", "PK1.", 1),
        valid.replacen("pk1.", "sig1.", 1),
        valid[4..].to_string(),
        hex::encode(key.as_bytes()),
        key.id().to_hex(),
        format!(" {valid}"),
        format!("{valid}\n"),
        format!("{valid}="),
        format!("pk1.+{}", &valid[5..]),
        format!("pk1./{}", &valid[5..]),
        format!("pk1.\0{}", &valid[5..]),
        broken,
    ] {
        let mut cfg = config(&f.issuer.public_key(), &authority(), 1);
        cfg["capability_issuers"] = json!([bad]);
        construct(&cfg).0.error(7);
        let mut changed = input.clone();
        changed["subject_key"] = json!(bad);
        f.evaluate(&changed).error(7);
    }
    let mut bytes = input.to_string().into_bytes();
    let index = bytes.windows(4).position(|w| w == b"pk1.").unwrap();
    bytes[index + 4] = 0xff;
    let invalid = CString::new(bytes).unwrap();
    // SAFETY: invalid UTF-8 is still a readable NUL-terminated C string.
    let result = unsafe { chio_kernel_evaluate_json(&f.kernel, invalid.as_ptr()) };
    assert!(Output::take(result).error(1).contains("UTF-8"));
    assert_eq!(f.evaluate(&input).success()["verdict"], "allow");
}

#[test]
fn malformed_caller_proof_across_the_binding_is_refused_without_panicking() {
    let f = Fixture::new();
    let input = f.envelope();
    let valid = input["caller_proof"].as_str().unwrap();
    let proof = String::from_utf8(Base64UrlUnpadded::decode_vec(valid).unwrap()).unwrap();
    let repeated = repeat_member(&proof, r#""capability_id":"cap-1""#);
    for bad in [
        String::new(),
        "é".into(),
        format!("{valid}="),
        format!("{valid}\n"),
        "A".repeat(23_000),
        Base64UrlUnpadded::encode_string(b"[]"),
        Base64UrlUnpadded::encode_string(&[0xff]),
        Base64UrlUnpadded::encode_string(repeated.as_bytes()),
    ] {
        let mut changed = input.clone();
        changed["caller_proof"] = json!(bad);
        assert!(f.evaluate(&changed).error(8).contains("Malformed"));
    }
    assert_eq!(f.evaluate(&input).success()["verdict"], "allow");
}

#[test]
fn empty_capability_issuer_set_is_refused_at_construction() {
    let key = Keypair::from_seed(&[1; 32]).public_key();
    let mut cfg = config(&key, &authority(), 1);
    cfg["capability_issuers"] = json!([]);
    construct(&cfg).0.error(10);
    cfg["capability_issuers"] = json!([key.to_text(), key.to_text()]);
    construct(&cfg).0.error(10);
    cfg["capability_issuers"] = json!([key.to_text()]);
    cfg["receipt_signers"] = json!([key.to_text()]);
    construct(&cfg).0.error(10);
}

#[test]
fn stale_trusted_issuers_member_is_refused() {
    let f = Fixture::new();
    let stale = json!([f.issuer.public_key().to_text()]);
    let mut cfg = config(&f.issuer.public_key(), &authority(), 1);
    cfg["trusted_issuers"] = stale.clone();
    construct(&cfg).0.error(10);
    let mut input = f.envelope();
    input["trusted_issuers"] = stale.clone();
    f.evaluate(&input).error(1);
    let mut inspect = context(&f.token);
    inspect["trusted_issuers"] = stale;
    f.verify(&inspect).error(1);
}

#[test]
fn second_kernel_with_the_same_replay_store_is_refused() {
    let key = Keypair::from_seed(&[1; 32]).public_key();
    let mut cfg = config(&key, &authority(), 1);
    let (result, first) = construct(&cfg);
    assert_eq!((result.status, result.code), (0, 0));
    assert!(construct(&cfg).0.error(10).contains("replay_store_in_use"));
    cfg["proof_replay_authority"]["expectation_id"] = json!("other");
    construct(&cfg).0.error(10);
    // SAFETY: the only live handle is returned exactly once.
    unsafe { chio_kernel_free(first) };
    let (result, next) = construct(&cfg);
    assert_eq!((result.status, result.code), (0, 0));
    // SAFETY: release the new, unused handle.
    unsafe { chio_kernel_free(next) };
}

#[test]
fn capability_issuer_listed_only_as_receipt_signer_is_untrusted() {
    let mut f = Fixture::new();
    let different = Keypair::from_seed(&[4; 32]);
    let mut cfg = config(&different.public_key(), &authority(), 1);
    cfg["receipt_signers"] = json!([f.issuer.public_key().to_text()]);
    f.kernel = ChioKernel::with_clock(&cfg.to_string(), Arc::new(FixedClock::new(f.now))).unwrap();
    assert!(f.inspect().error(3).contains("trusted authority set"));
    f.verify(&context(&f.token)).error(3);
    assert_eq!(f.evaluate(&f.envelope()).success()["verdict"], "deny");
}

#[test]
fn cpp_denies_grants_needing_mediated_authorization() {
    let f = Fixture::new();
    for index in 0..4 {
        let mut body = f.token.body();
        let grant = &mut body.scope.grants[0];
        let amount = MonetaryAmount {
            units: 1,
            currency: "USD".into(),
        };
        match index {
            0 => grant.max_invocations = Some(1),
            1 => grant.max_cost_per_invocation = Some(amount),
            2 => grant.max_total_cost = Some(amount),
            _ => grant.dpop_required = Some(true),
        }
        let token =
            CapabilityToken::sign(body, &role(&f.issuer, AuthorityRole::Capability)).unwrap();
        let input = f.envelope_for(&token, "echo", json!({}), &format!("{NONCE}{index}"));
        let result = f.evaluate(&input).success();
        assert_eq!(result["verdict"], "deny", "{result}");
        assert!(
            result["reason"]
                .as_str()
                .unwrap()
                .contains("mediated authorization"),
            "{result}"
        );
    }
}

#[test]
fn outputs_carry_key_ids_only() {
    let f = Fixture::new();
    for result in [f.inspect(), f.verify(&context(&f.token))] {
        assert!(!result.text.contains("pk1."));
        let value = result.success();
        assert_eq!(value["issuer_key_id"], f.issuer.public_key().id().to_hex());
        assert_eq!(
            value["subject_key_id"],
            f.subject.public_key().id().to_hex()
        );
        for field in ["issuer_key_id", "subject_key_id"] {
            let id = value[field].as_str().unwrap();
            assert_eq!(id.len(), 64);
            assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        }
    }
    let verdict = f.evaluate(&f.envelope());
    assert!(!verdict.text.contains("pk1."));
    assert_eq!(verdict.success()["verdict"], "allow");
    let result = sign_with_receipt_seed(&receipt_body_text(), None);
    assert!(!result.text.contains("pk1."));
    assert_eq!(
        result.success()["signer"],
        receipt_key().public_key().id().to_hex()
    );
}

fn make_receipt_body_json(keypair: &Keypair, content_hash: String) -> String {
    let body = ChioReceiptBody {
        id: "rcpt-cpp-1".to_string(),
        timestamp: ISSUED_AT,
        capability_id: "cap-1".to_string(),
        tool_server: "srv-a".to_string(),
        tool_name: "echo".to_string(),
        action: ToolCallAction::from_parameters(json!({"msg": "hi"})).unwrap(),
        decision: Some(Decision::Allow),
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        content_hash,
        policy_hash: "0".repeat(64),
        evidence: vec![],
        metadata: None,
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: keypair.public_key().id(),
        subject: None,
    };
    serde_json::to_string(&body).unwrap()
}

#[test]
fn returned_buffer_can_be_read_modified_and_freed() {
    let mut value = String::with_capacity(64);
    value.push_str("data");
    let buffer = ChioKernelFfiBuffer::from_string(value);
    assert_eq!(buffer.len, 4);
    // SAFETY: this buffer owns four initialized bytes and has not been freed.
    let bytes = unsafe { std::slice::from_raw_parts_mut(buffer.ptr, buffer.len) };
    assert_eq!(bytes, b"data");
    bytes[0] = b'D';
    assert_eq!(bytes, b"Data");
    // SAFETY: return the original allocation, with its original length, exactly once.
    unsafe { chio_kernel_buffer_free(buffer) };
}

const RECEIPT_SEED: [u8; 32] = [0xa5; 32];
const CONTENT: &[u8] = br#"{"shown":"to-the-human"}"#;

fn receipt_key() -> Keypair {
    Keypair::from_seed(&RECEIPT_SEED)
}

fn receipt_body_text() -> String {
    make_receipt_body_json(&receipt_key(), sha256_hex(CONTENT))
}

fn sign(body: &str, content: Option<&str>, seed: &mut [u8]) -> Output {
    let body = CString::new(body).unwrap();
    let content = content.map(|s| CString::new(s).unwrap());
    let result = match content {
        // SAFETY: both C strings stay live and separate from the exclusive seed.
        Some(hex) => unsafe {
            chio_kernel_sign_receipt_json(
                body.as_ptr(),
                hex.as_ptr(),
                seed.as_mut_ptr(),
                seed.len(),
            )
        },
        // SAFETY: the body stays live and the seed is disjoint and writable.
        None => unsafe {
            chio_kernel_sign_receipt_relaying_trusted_body_json(
                body.as_ptr(),
                seed.as_mut_ptr(),
                seed.len(),
            )
        },
    };
    assert!(seed.iter().all(|byte| *byte == 0));
    Output::take(result)
}

fn sign_with_receipt_seed(body: &str, content: Option<&str>) -> Output {
    let mut seed = RECEIPT_SEED;
    sign(body, content, &mut seed)
}

fn assert_receipt(result: Output) {
    let signed: ChioReceipt = serde_json::from_value(result.success()).unwrap();
    assert!(signed
        .verify_signature(&receipt_key().public_key())
        .unwrap());
    assert_eq!(signed.signer, receipt_key().public_key().id());
    assert!(signed.subject.is_none());
}

#[test]
fn ffi_sign_receipt_recompute_accepts_matching_content() {
    assert_receipt(sign_with_receipt_seed(
        &receipt_body_text(),
        Some(&hex::encode(CONTENT)),
    ));
}

#[test]
fn ffi_sign_receipt_refuses_render_a_sign_b() {
    let hash_b = sha256_hex(br#"{"secretly":"signed-instead"}"#);
    let body = make_receipt_body_json(&receipt_key(), hash_b);
    let error = sign_with_receipt_seed(&body, Some(&hex::encode(CONTENT))).error(6);
    assert!(error.contains("WYSIWYS refused"));
}

#[test]
fn ffi_sign_receipt_relay_signs_without_preimage() {
    let arbitrary = make_receipt_body_json(&receipt_key(), "a".repeat(64));
    assert_receipt(sign_with_receipt_seed(&arbitrary, None));
}

#[test]
fn caller_cannot_supply_a_receipt_subject() {
    let mut body: Value = serde_json::from_str(&receipt_body_text()).unwrap();
    body["subject"] = json!(Keypair::from_seed(&[2; 32]).public_key().id());
    let hex = hex::encode(CONTENT);
    for content in [Some(hex.as_str()), None] {
        let error = sign_with_receipt_seed(&body.to_string(), content).error(6);
        assert!(error.contains("AdmissionMismatch"));
    }
}

#[test]
fn signing_seed_is_zeroized_on_every_path() {
    let body = receipt_body_text();
    let hex = hex::encode(CONTENT);
    for content in [Some(hex.as_str()), None] {
        assert_receipt(sign_with_receipt_seed(&body, content));
        sign(&body, content, &mut [0; 32]).error(11);
        for size in [0, 1, 31, 33, 128] {
            sign(&body, content, &mut vec![0x56; size]).error(12);
        }
        sign_with_receipt_seed("{", content).error(1);
        sign(&body, content, &mut [0x56; 32]).error(5);
    }
    sign_with_receipt_seed(&body, Some("not hex")).error(2);
    let mut seed = RECEIPT_SEED;
    // SAFETY: null body and content are supported errors, and seed is exclusively writable.
    let null_body = unsafe {
        chio_kernel_sign_receipt_json(ptr::null(), ptr::null(), seed.as_mut_ptr(), seed.len())
    };
    Output::take(null_body).null_argument();
    assert_eq!(seed, [0; 32]);
    let mut seed = RECEIPT_SEED;
    // SAFETY: null body is a supported error, and seed is exclusively writable.
    let null_body = unsafe {
        chio_kernel_sign_receipt_relaying_trusted_body_json(
            ptr::null(),
            seed.as_mut_ptr(),
            seed.len(),
        )
    };
    Output::take(null_body).null_argument();
    assert_eq!(seed, [0; 32]);
    let mut seed = RECEIPT_SEED;
    // SAFETY: the seed slice stays exclusive during this deliberate unwind.
    let caught = run_ffi(|| unsafe {
        with_seed(seed.as_mut_ptr(), seed.len(), |_| panic!("signing panic"))
    });
    assert_eq!(Output::take(caught).status, CHIO_KERNEL_FFI_STATUS_PANIC);
    assert_eq!(seed, [0; 32]);
}

#[test]
fn seed_errors_do_not_echo_the_seed() {
    for content in [Some("00"), None] {
        let error = sign("{}", content, &mut [0xa5; 31]).error(12);
        assert_eq!(error, "invalid_seed");
        assert!(!error.contains("165") && !error.to_ascii_lowercase().contains("a5"));
        let error = sign_with_receipt_seed("invalid", content).error(1);
        assert!(!error.contains("165") && !error.to_ascii_lowercase().contains("a5"));
    }
}

#[test]
fn all_zero_seed_is_refused() {
    let result = sign(&receipt_body_text(), None, &mut [0; 32]);
    assert_eq!(result.error(11), "weak_entropy");
}

#[test]
fn c_abi_refuses_an_all_zero_seed() {
    let result = sign(
        &receipt_body_text(),
        Some(&hex::encode(CONTENT)),
        &mut [0; 32],
    );
    assert_eq!(result.error(11), "weak_entropy");
}

#[test]
fn ffi_abi_version_is_two() {
    assert_eq!(CHIO_CPP_KERNEL_FFI_ABI_VERSION, 2);
    assert_eq!(chio_kernel_ffi_abi_version(), 2);
    let value = Output::take(chio_kernel_build_info()).success();
    assert_eq!(value["abi_version"], 2);
}

#[test]
fn exported_api_has_no_clock_parameter() {
    let _: unsafe extern "C" fn(*const c_char, *mut *mut ChioKernel) -> ChioKernelFfiResult =
        chio_kernel_new;
    let _: OperationFn = chio_kernel_evaluate_json;
    let _: OperationFn = chio_kernel_verify_capability_json;
    let _: OperationFn = chio_kernel_verify_capability_with_context_json;
    let _: unsafe extern "C" fn(
        *const c_char,
        *const c_char,
        *mut u8,
        usize,
    ) -> ChioKernelFfiResult = chio_kernel_sign_receipt_json;
    let _: unsafe extern "C" fn(*const c_char, *mut u8, usize) -> ChioKernelFfiResult =
        chio_kernel_sign_receipt_relaying_trusted_body_json;

    let f = Fixture::new();
    let mut cfg = config(&f.issuer.public_key(), &authority(), 1);
    cfg["now_secs"] = json!(0);
    construct(&cfg).0.error(10);
    let mut inspect = context(&f.token);
    inspect["now_secs"] = json!(0);
    f.verify(&inspect).error(1);
    let mut input = f.envelope();
    input["now_secs"] = json!(ISSUED_AT);
    f.evaluate(&input).error(1);
}

#[test]
fn panic_inside_an_entry_point_returns_the_panic_status() {
    let output = Output::take(run_ffi(|| panic!("private panic payload")));
    assert_eq!((output.status, output.code), (2, 255));
    assert_eq!(output.text, "panic while executing Chio kernel FFI helper");
}

fn exports() -> impl Iterator<Item = (&'static str, &'static str)> {
    include_str!("lib.rs")
        .split("#[no_mangle]")
        .skip(1)
        .map(|item| {
            let (signature, body) = item.split_once('{').unwrap();
            assert!(signature.contains("extern \"C\" fn "));
            let name = signature
                .split_once(" fn ")
                .unwrap()
                .1
                .split_once('(')
                .unwrap()
                .0;
            (name, body.split_once("\n}").unwrap().0)
        })
}

#[test]
fn every_exported_entry_point_runs_inside_run_ffi() {
    let source = include_str!("lib.rs");
    assert_eq!(
        exports().count(),
        source.matches("extern \"C\" fn ").count()
    );
    for (name, body) in exports() {
        if !matches!(
            name,
            "chio_kernel_ffi_abi_version" | "chio_kernel_buffer_free"
        ) {
            assert!(body.contains("run_ffi("), "{name}");
        }
    }
}

#[test]
fn header_lists_every_exported_symbol() {
    let names: BTreeSet<_> = exports().map(|(name, _)| name).collect();
    let includes: BTreeSet<_> = include_str!("../cbindgen.toml")
        .split_once("include = [")
        .unwrap()
        .1
        .split_once(']')
        .unwrap()
        .0
        .split('"')
        .filter(|name| name.starts_with("chio_kernel_"))
        .collect();
    let declared: BTreeSet<_> = include_str!("../include/chio/chio_kernel_ffi.h")
        .split_whitespace()
        .filter_map(|token| token.split_once('('))
        .map(|(name, _)| name)
        .filter(|name| name.starts_with("chio_kernel_"))
        .collect();
    assert_eq!(names.len(), 10);
    assert_eq!(names, includes);
    assert_eq!(names, declared);
}

#[test]
fn null_pointer_returns_null_argument_status() {
    let f = Fixture::new();
    for operation in OPERATIONS {
        // SAFETY: the handle is live and a null string is a defined error.
        Output::take(unsafe { operation(&f.kernel, ptr::null()) }).null_argument();
    }
    let mut handle = ptr::null_mut();
    // SAFETY: a null input is a defined error and handle is exclusive.
    Output::take(unsafe { chio_kernel_new(ptr::null(), &mut handle) }).null_argument();
    // SAFETY: a null output is a defined error.
    Output::take(unsafe { chio_kernel_new(ptr::null(), ptr::null_mut()) }).null_argument();
    assert!(handle.is_null());
}

#[test]
fn null_kernel_handle_returns_null_argument_status() {
    let text = CString::new("{}").unwrap();
    for operation in OPERATIONS {
        // SAFETY: a null handle is a defined error and text is live.
        Output::take(unsafe { operation(ptr::null(), text.as_ptr()) }).null_argument();
    }
    // SAFETY: a null release is a documented no-op.
    unsafe { chio_kernel_free(ptr::null_mut()) };
}

#[test]
fn null_seed_pointer_returns_null_argument_status() {
    let text = CString::new("{}").unwrap();
    // SAFETY: a null seed is a defined error and the strings remain live.
    let result =
        unsafe { chio_kernel_sign_receipt_json(text.as_ptr(), text.as_ptr(), ptr::null_mut(), 32) };
    Output::take(result).null_argument();
    // SAFETY: the relay has the same null-seed contract.
    let result = unsafe {
        chio_kernel_sign_receipt_relaying_trusted_body_json(text.as_ptr(), ptr::null_mut(), 32)
    };
    Output::take(result).null_argument();
}

#[test]
fn poisoned_kernel_refuses_every_later_call() {
    let f = Fixture::new();
    // SAFETY: this live kernel remains owned by the fixture through the unwind.
    let panic = run_ffi(|| unsafe { with_kernel(&f.kernel, |_, _| panic!("test-only poison")) });
    assert_eq!(Output::take(panic).status, 2);
    for result in [
        f.inspect(),
        f.verify(&context(&f.token)),
        f.evaluate(&f.envelope()),
    ] {
        assert_eq!(result.error(255), "kernel_unavailable");
    }
}

const REPEATED_KEY: &str = "urn:chio:error:attest:signed-json-invalid-input";

fn repeat_member(json: &str, member: &str) -> String {
    assert_eq!(json.matches(member).count(), 1, "{member} occurs once");
    json.replacen(member, &format!("{member},{member}"), 1)
}

fn exponent_member(json: &str, member: &str) -> String {
    assert_eq!(json.matches(member).count(), 1, "{member} occurs once");
    json.replacen(member, &format!("{member}e0"), 1)
}

fn assert_signed_input_refused(result: Output, context: &str) {
    assert_eq!(result.error(1), format!("{context}: {REPEATED_KEY}"));
}

fn check_signed_members(alter: fn(&str, &str) -> String, token_member: &str, receipt_member: &str) {
    let f = Fixture::new();
    let token = serde_json::to_string(&f.token).unwrap();
    let input = f.envelope().to_string();
    let inspect = context(&f.token).to_string();
    for (operation, text, label) in [
        (
            chio_kernel_evaluate_json as OperationFn,
            input,
            "evaluate request",
        ),
        (
            chio_kernel_verify_capability_json,
            token,
            "capability token",
        ),
        (
            chio_kernel_verify_capability_with_context_json,
            inspect,
            "verify capability request",
        ),
    ] {
        f.call(operation, &text).success();
        assert_signed_input_refused(f.call(operation, &alter(&text, token_member)), label);
    }

    let body = receipt_body_text();
    let hex = hex::encode(CONTENT);
    for content in [None, Some(hex.as_str())] {
        assert_receipt(sign_with_receipt_seed(&body, content));
        assert_signed_input_refused(
            sign_with_receipt_seed(&alter(&body, receipt_member), content),
            "receipt body",
        );
    }
}

#[test]
fn entry_points_refuse_a_repeated_key_in_the_original_json() {
    check_signed_members(repeat_member, r#""id":"cap-1""#, r#""id":"rcpt-cpp-1""#);
}

#[test]
fn signed_entry_points_refuse_a_non_canonical_number() {
    let f = Fixture::new();
    let args = json!({"threshold":1e-7});
    for number in ["1e-07", "1.0E-7"] {
        let input = f
            .envelope_for(&f.token, "echo", args.clone(), &format!("{NONCE}{number}"))
            .to_string();
        let altered = input.replacen(
            &args.to_string(),
            &format!(r#"{{"threshold":{number}}}"#),
            1,
        );
        assert!(altered.contains(number));
        let result = f.call(chio_kernel_evaluate_json, &altered).success();
        assert_eq!(result["verdict"], "allow");
    }
    check_signed_members(
        exponent_member,
        &format!(r#""issued_at":{ISSUED_AT}"#),
        &format!(r#""timestamp":{ISSUED_AT}"#),
    );
}

#[test]
fn json_entry_points_refuse_input_over_the_bound() {
    let f = Fixture::new();
    let oversized = " ".repeat(MAX_JSON_INPUT_BYTES + 1);
    for operation in OPERATIONS {
        let error = f.call(operation, &oversized).error(1);
        assert!(error.ends_with("urn:chio:error:attest:signed-json-too-large"));
    }
    for content in [None, Some("00")] {
        let error = sign_with_receipt_seed(&oversized, content).error(1);
        assert!(error.ends_with("urn:chio:error:attest:signed-json-too-large"));
    }
}
