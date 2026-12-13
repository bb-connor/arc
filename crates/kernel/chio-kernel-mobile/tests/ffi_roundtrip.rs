#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Rust tests of the entry points called by the generated mobile bindings.

#[path = "support/receipt.rs"]
mod receipt;
mod support;

use chio_core_types::capability::{
    attenuation::{scope_hash, DelegationLink, DelegationLinkBody, ScopeHash},
    scope::{ChioScope, MonetaryAmount, Operation, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core_types::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core_types::{AuthorityRole, KeySet, Keypair};
use chio_kernel_core::subject_proof::ProofReplayAuthority;
use chio_kernel_mobile::{
    attest_app_attest, attest_play_integrity, inspect_mobile_receipt_envelopes, sign_receipt,
    sign_receipt_relaying_trusted_body, verify_app_attest_evidence, verify_play_integrity_evidence,
    ChioMobileError, PortableKernel,
};
use serde_json::{json, Value};
use support::{authority, config, prove, signer};

const ISSUED_AT: u64 = 1_700_000_000;
const EXPIRES_AT: u64 = 5_000_000_000;

fn echo_grant() -> ToolGrant {
    ToolGrant {
        server_id: "srv-a".to_string(),
        tool_name: "echo".to_string(),
        operations: vec![Operation::Invoke],
        constraints: vec![],
        max_invocations: None,
        max_cost_per_invocation: None,
        max_total_cost: None,
        dpop_required: None,
    }
}

struct Fixture {
    issuer: Keypair,
    subject: Keypair,
    domain: ProofReplayAuthority,
    kernel: PortableKernel,
    token: CapabilityToken,
    pin: ScopeHash,
}

impl Fixture {
    fn new() -> Self {
        Self::with_grant(echo_grant(), false)
    }

    fn delegated() -> Self {
        let mut grant = echo_grant();
        grant.operations.push(Operation::Delegate);
        Self::with_grant(grant, true)
    }

    fn with_grant(grant: ToolGrant, delegated: bool) -> Self {
        let issuer = Keypair::generate();
        let subject = Keypair::generate();
        let domain = authority();
        let kernel = PortableKernel::new(config(&issuer, &domain).to_string()).unwrap();
        let policy = ChioScope {
            grants: vec![grant],
            ..Default::default()
        };
        let pin = scope_hash(&policy).unwrap();
        let mut body = CapabilityTokenBody {
            id: "cap-ffi".into(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope: policy,
            issued_at: ISSUED_AT,
            expires_at: EXPIRES_AT,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        };
        let ca = signer(&issuer, AuthorityRole::Capability);
        let token = if delegated {
            let parent = Keypair::generate();
            body.id = "cap-child".into();
            body.delegation_chain.push(
                DelegationLink::sign(
                    DelegationLinkBody {
                        capability_id: "cap-parent".into(),
                        delegator: parent.public_key().id(),
                        delegatee: subject.public_key().id(),
                        attenuations: vec![],
                        timestamp: ISSUED_AT,
                        scope_hash: pin.clone(),
                        aggregate_budget: None,
                        cumulative_approval: None,
                    },
                    &signer(&parent, AuthorityRole::Subject),
                )
                .unwrap(),
            );
            let keys = KeySet::from_untrusted_keys([parent.public_key()]).unwrap();
            CapabilityToken::sign_with_keys(body, keys, &ca).unwrap()
        } else {
            CapabilityToken::sign(body, &ca).unwrap()
        };
        Self {
            issuer,
            subject,
            domain,
            kernel,
            token,
            pin,
        }
    }

    fn context(&self) -> Value {
        let mut context = json!({
            "token": self.token,
            "capability_trust_roots": { (self.issuer.public_key().id().to_hex()): self.pin },
        });
        if !self.token.delegation_chain.is_empty() {
            context["parent_budget_snapshots"] = json!([parent_budget_snapshot("cap-parent")]);
        }
        context
    }

    fn request(&self) -> Value {
        let mut envelope = self.context();
        envelope.as_object_mut().unwrap().remove("token");
        envelope["capability"] = json!(self.token);
        envelope["request"] = json!({
            "request_id": "req-1",
            "tool_name": "echo",
            "server_id": "srv-a",
            "arguments": {"msg": "hello"},
        });
        prove(&mut envelope, &self.subject, &self.domain);
        envelope
    }

    fn evaluate(&self, request: &Value) -> Value {
        serde_json::from_str(&self.kernel.evaluate(request.to_string()).unwrap()).unwrap()
    }

    fn refused(&self, request: &Value, reason: &str) {
        let err = self.kernel.evaluate(request.to_string()).unwrap_err();
        assert!(
            matches!(&err, ChioMobileError::SubjectProofRefused { message } if message.contains(reason)),
            "{err}"
        );
    }
}

fn make_receipt_body(keypair: &Keypair) -> ChioReceiptBody {
    make_receipt_body_with_content_hash(keypair, "0".repeat(64))
}

fn make_receipt_body_with_content_hash(keypair: &Keypair, content_hash: String) -> ChioReceiptBody {
    receipt::make_receipt_body_with_content_hash(keypair, content_hash).unwrap()
}

fn parent_budget_snapshot(parent_id: &str) -> serde_json::Value {
    serde_json::json!({
        "parent_token_id": parent_id,
        "parent_share_bps": 10_000,
        "admitted_children": [],
    })
}

fn oversubscribed_budget_snapshot(parent_id: &str) -> serde_json::Value {
    serde_json::json!({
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
fn evaluate_allow_roundtrip() {
    let f = Fixture::new();
    let response = f.evaluate(&f.request());
    assert_eq!(response["verdict"], "allow");
    assert_eq!(response["matched_grant_index"], 0);
    assert!(response.get("reason").is_none());
}

#[test]
fn mobile_still_denies_grants_needing_mediated_authorization() {
    let usd = |units| MonetaryAmount {
        units,
        currency: "USD".to_string(),
    };
    let grants = [
        ToolGrant {
            dpop_required: Some(true),
            ..echo_grant()
        },
        ToolGrant {
            max_invocations: Some(3),
            ..echo_grant()
        },
        ToolGrant {
            max_cost_per_invocation: Some(usd(5)),
            ..echo_grant()
        },
        ToolGrant {
            max_total_cost: Some(usd(50)),
            ..echo_grant()
        },
    ];

    for grant in grants {
        let f = Fixture::with_grant(grant, false);
        let response = f.evaluate(&f.request());
        assert_eq!(response["verdict"], "deny");
        assert_eq!(
            response["reason"],
            "grant requires mediated authorization (DPoP/usage accounting) unavailable to the offline mobile gate"
        );
        assert_eq!(response["matched_grant_index"], 0);
    }
}

#[test]
fn evaluate_allows_delegated_token_with_parent_budget_snapshot() {
    let f = Fixture::delegated();
    let response = f.evaluate(&f.request());
    assert_eq!(response["verdict"], "allow");
    assert_eq!(response["matched_grant_index"], 0);
}

#[test]
fn evaluate_rejects_oversubscribed_delegated_sibling() {
    let f = Fixture::delegated();
    let mut request = f.request();
    request["parent_budget_snapshots"] = json!([oversubscribed_budget_snapshot("cap-parent")]);
    let response = f.evaluate(&request);
    assert_eq!(response["verdict"], "deny");
    let reason = response["reason"].as_str().unwrap();
    assert!(reason.contains("budget split rejected"), "reason: {reason}");
}

#[test]
fn evaluate_deny_out_of_scope() {
    let f = Fixture::new();
    let mut request = f.request();
    request["request"]["tool_name"] = json!("unknown-tool");
    prove(&mut request, &f.subject, &f.domain);
    let response = f.evaluate(&request);
    assert_eq!(response["verdict"], "deny");
    let reason = response["reason"].as_str().unwrap();
    assert!(
        reason.contains("not in capability scope"),
        "reason: {reason}"
    );
}

#[test]
fn evaluate_deny_expired_capability() {
    let mut f = Fixture::new();
    let mut body = f.token.body();
    body.expires_at = ISSUED_AT + 100;
    f.token = CapabilityToken::sign(body, &signer(&f.issuer, AuthorityRole::Capability)).unwrap();
    let response = f.evaluate(&f.request());
    assert_eq!(response["verdict"], "deny");
    let reason = response["reason"].as_str().unwrap();
    assert!(reason.contains("expired"), "reason: {reason}");
}

#[test]
fn evaluate_rejects_malformed_json() {
    let err = Fixture::new()
        .kernel
        .evaluate("not json".into())
        .unwrap_err();
    assert!(
        matches!(err, ChioMobileError::InvalidJson { message } if message.contains("evaluate request"))
    );
}

#[test]
fn evaluate_rejects_unsupported_authorization_extensions() {
    let f = Fixture::new();
    let mut request = f.request();
    request["request"]["approval_tokens"] = json!([{"opaque": true}]);
    request.as_object_mut().unwrap().remove("caller_proof");
    let err = f.kernel.evaluate(request.to_string()).unwrap_err();
    assert!(matches!(err, ChioMobileError::InvalidCapability { message }
        if message.contains("cannot authenticate governed approvals")));
}

#[test]
fn evaluate_rejects_unnegotiated_approval_set_proposal_and_governed_intent() {
    let f = Fixture::new();
    let envelope = f.request();
    let positive = f.evaluate(&envelope);
    assert_eq!(positive["verdict"], "allow");
    for field in [
        "approval_tokens",
        "threshold_approval_proposal",
        "governed_intent",
        "approval_token",
        "supplemental_authorization",
    ] {
        let mut changed = envelope.clone();
        changed["request"][field] = if field == "approval_tokens" {
            serde_json::json!([{"artifact":"one"}, {"artifact":"two"}])
        } else {
            serde_json::json!({"artifact":field})
        };
        let error = f.kernel.evaluate(changed.to_string()).unwrap_err();
        assert!(
            matches!(error, ChioMobileError::InvalidCapability { message }
            if message.contains("cannot authenticate governed approvals")),
            "{field}"
        );
    }
}

#[test]
fn sign_receipt_roundtrip_and_verifies() {
    // WYSIWYS: the public signer recomputes content_hash over the
    // canonical content preimage. A matching content+hash pair signs and
    // verifies.
    let keypair = Keypair::generate();
    let canonical_content = br#"{"shown":"to-the-human"}"#.to_vec();
    let content_hash = chio_core_types::crypto::sha256_hex(&canonical_content);
    let body = make_receipt_body_with_content_hash(&keypair, content_hash);
    let body_json = serde_json::to_string(&body).unwrap();
    let seed = keypair.seed_bytes().to_vec();

    let signed_json =
        sign_receipt(body_json, hex::encode(&canonical_content), seed).expect("sign receipt");
    let receipt: ChioReceipt = serde_json::from_str(&signed_json).expect("parse signed receipt");
    assert!(receipt.verify_signature(&keypair.public_key()).unwrap());
    assert_eq!(receipt.signer, keypair.public_key().id());
}

#[test]
fn sign_receipt_accepts_empty_preimage_stream_receipt() {
    // WYSIWYS: a zero-chunk stream receipt has an empty-byte canonical preimage,
    // which encodes to the empty hex string. The public mobile signer must NOT
    // reject the empty preimage: `body.content_hash` is sha256 of those empty
    // bytes, so the WYSIWYS recompute gate passes and the receipt signs.
    let keypair = Keypair::generate();
    let canonical_content: Vec<u8> = Vec::new();
    let content_hash = chio_core_types::crypto::sha256_hex(&canonical_content);
    let body = make_receipt_body_with_content_hash(&keypair, content_hash);
    let body_json = serde_json::to_string(&body).unwrap();

    // Empty preimage -> empty canonical-content hex string.
    let signed_json = sign_receipt(body_json, String::new(), keypair.seed_bytes().to_vec())
        .expect("empty-preimage stream receipt must sign");
    let receipt: ChioReceipt = serde_json::from_str(&signed_json).expect("parse signed receipt");
    assert!(receipt.verify_signature(&keypair.public_key()).unwrap());
    assert_eq!(receipt.signer, keypair.public_key().id());
}

#[test]
fn sign_receipt_refuses_render_a_sign_b() {
    // WYSIWYS render-A/sign-B regression: the body claims
    // hash(B) while the canonical content handed to the public signer is A.
    // The recompute-and-refuse gate inside `chio_kernel_core::sign_receipt`
    // MUST reject this fail-closed. Without the fix (relaying the trusted body
    // without recomputing) this forgery would be signed.
    let keypair = Keypair::generate();
    let content_a = br#"{"shown":"to-the-human"}"#.to_vec();
    let hash_b = chio_core_types::crypto::sha256_hex(br#"{"secretly":"signed-instead"}"#);
    let body = make_receipt_body_with_content_hash(&keypair, hash_b);
    let body_json = serde_json::to_string(&body).unwrap();

    let err = sign_receipt(
        body_json,
        hex::encode(&content_a),
        keypair.seed_bytes().to_vec(),
    )
    .expect_err("render-A/sign-B must be refused");
    match err {
        ChioMobileError::SigningFailed { message } => {
            assert!(message.contains("WYSIWYS refused"), "got: {message}");
        }
        other => panic!("expected SigningFailed (WYSIWYS), got {other:?}"),
    }
}

#[test]
fn sign_receipt_rejects_kernel_key_mismatch() {
    // Use matching content+hash so the recompute gate passes and the kernel-key
    // check (which runs after recompute) is what fires.
    let keypair_body = Keypair::generate();
    let keypair_signer = Keypair::generate();
    let canonical_content = br#"{"shown":"to-the-human"}"#.to_vec();
    let content_hash = chio_core_types::crypto::sha256_hex(&canonical_content);
    let body = make_receipt_body_with_content_hash(&keypair_body, content_hash);
    let body_json = serde_json::to_string(&body).unwrap();

    let err = sign_receipt(
        body_json,
        hex::encode(&canonical_content),
        keypair_signer.seed_bytes().to_vec(),
    )
    .unwrap_err();
    match err {
        ChioMobileError::SignerKeyMismatch { .. } => {}
        other => panic!("expected SignerKeyMismatch, got {other:?}"),
    }
}

#[test]
fn all_zero_seed_is_refused() {
    let zero_seed = [0u8; 32];
    let keypair = Keypair::from_seed(&zero_seed);
    let canonical_content = br#"{"shown":"to-the-human"}"#.to_vec();
    let content_hash = chio_core_types::crypto::sha256_hex(&canonical_content);
    let body = make_receipt_body_with_content_hash(&keypair, content_hash);
    let body_json_result = serde_json::to_string(&body);
    assert!(
        body_json_result.is_ok(),
        "receipt body fixture should serialize"
    );
    let body_json = body_json_result.unwrap_or_default();

    let result = sign_receipt(
        body_json,
        hex::encode(&canonical_content),
        zero_seed.to_vec(),
    );
    assert!(
        matches!(result, Err(ChioMobileError::WeakEntropy { .. })),
        "zero seed must return WeakEntropy"
    );
    if let Err(ChioMobileError::WeakEntropy { message }) = result {
        assert!(message.contains("all-zero signing seed"));
    }
}

#[test]
fn sign_receipt_relaying_trusted_body_signs_without_preimage() {
    // The explicitly named relay seam is the only path that forwards
    // a trusted body without a content preimage; it trusts `content_hash`.
    let keypair = Keypair::generate();
    let body = make_receipt_body(&keypair);
    let body_json = serde_json::to_string(&body).unwrap();

    let signed_json = sign_receipt_relaying_trusted_body(body_json, keypair.seed_bytes().to_vec())
        .expect("relay seam signs an upstream-trusted body");
    let receipt: ChioReceipt = serde_json::from_str(&signed_json).expect("parse signed receipt");
    assert!(receipt.verify_signature(&keypair.public_key()).unwrap());
    assert_eq!(receipt.signer, keypair.public_key().id());
}

#[test]
fn verify_capability_happy_path() {
    let f = Fixture::new();
    let mut body = f.token.body();
    body.id = "cap-verify".into();
    body.issued_at = 1_000_000_000;
    let token = CapabilityToken::sign(body, &signer(&f.issuer, AuthorityRole::Capability)).unwrap();
    let verified = f
        .kernel
        .verify_capability(serde_json::to_string(&token).unwrap())
        .unwrap();
    assert_eq!(verified.id, "cap-verify");
    assert_eq!(
        verified.subject_key_id,
        f.subject.public_key().id().to_hex()
    );
    assert_eq!(verified.issuer_key_id, f.issuer.public_key().id().to_hex());
    assert!(verified.scope_json.contains("srv-a"));
    assert_eq!(verified.issued_at, 1_000_000_000);
    assert_eq!(verified.expires_at, 5_000_000_000);
}

#[test]
fn verify_capability_with_context_allows_delegated_token_with_parent_budget_snapshot() {
    let f = Fixture::delegated();
    let verified = f
        .kernel
        .verify_capability_with_context(f.context().to_string())
        .unwrap();
    assert_eq!(verified.id, "cap-child");
    assert_eq!(
        verified.subject_key_id,
        f.subject.public_key().id().to_hex()
    );
}

#[test]
fn verify_capability_with_context_rejects_oversubscribed_delegated_sibling() {
    let f = Fixture::delegated();
    let mut context = f.context();
    context["parent_budget_snapshots"] = json!([oversubscribed_budget_snapshot("cap-parent")]);
    let err = f
        .kernel
        .verify_capability_with_context(context.to_string())
        .unwrap_err();
    assert!(
        matches!(err, ChioMobileError::InvalidCapability { message } if message.contains("sibling-sum budget split"))
    );
}

#[test]
fn verify_capability_rejects_untrusted_issuer() {
    let f = Fixture::new();
    let other =
        PortableKernel::new(config(&Keypair::generate(), &authority()).to_string()).unwrap();
    let err = other
        .verify_capability(serde_json::to_string(&f.token).unwrap())
        .unwrap_err();
    assert!(
        matches!(err, ChioMobileError::InvalidCapability { message } if message.contains("trusted authority"))
    );
}

#[test]
fn evaluate_without_subject_proof_is_refused() {
    let f = Fixture::new();
    let request = f.request();
    for member in ["subject_key", "caller_proof"] {
        let mut incomplete = request.clone();
        incomplete.as_object_mut().unwrap().remove(member);
        f.refused(&incomplete, "subject_proof_required");
    }
    assert_eq!(f.evaluate(&request)["verdict"], "allow");
}

#[test]
fn subject_proof_under_another_key_is_refused() {
    let f = Fixture::new();
    let mut request = f.request();
    let other = Keypair::generate();
    prove(&mut request, &other, &f.domain);
    f.refused(&request, "SignerNotSubject");
    request["subject_key"] = json!(f.subject.public_key().to_text());
    f.refused(&request, "SignerNotSubject");
}

#[test]
fn replayed_subject_proof_is_refused() {
    let f = Fixture::new();
    let request = f.request();
    assert_eq!(f.evaluate(&request)["verdict"], "allow");
    f.refused(&request, "Replayed");
}

#[test]
fn subject_proof_for_another_request_is_refused() {
    let f = Fixture::new();
    let request = f.request();
    for (name, value) in [
        ("tool_name", json!("other")),
        ("server_id", json!("srv-b")),
        ("arguments", json!({"msg":"other"})),
    ] {
        let mut changed = request.clone();
        changed["request"][name] = value;
        f.refused(&changed, "Binding");
    }
    assert_eq!(f.evaluate(&request)["verdict"], "allow");
}

#[test]
fn subject_proof_for_another_replay_authority_is_refused() {
    let f = Fixture::new();
    let mut request = f.request();
    prove(&mut request, &f.subject, &authority());
    f.refused(&request, "Binding");
}

#[test]
fn subject_proof_for_an_untrusted_capability_burns_no_nonce() {
    let f = Fixture::new();
    let request = f.request();
    let mut untrusted = request.clone();
    let foreign = Keypair::generate();
    let mut body = f.token.body();
    body.issuer = foreign.public_key().id();
    untrusted["capability"] =
        json!(CapabilityToken::sign(body, &signer(&foreign, AuthorityRole::Capability)).unwrap());
    untrusted["capability_trust_roots"] = json!({ (foreign.public_key().id().to_hex()): f.pin });
    let denied = f.evaluate(&untrusted);
    assert_eq!(denied["verdict"], "deny");
    assert_eq!(denied["reason"], "capability issuer is not a trusted CA");
    assert_eq!(f.evaluate(&request)["verdict"], "allow");
}

#[test]
fn evaluation_and_context_require_independent_scope_pins() {
    let f = Fixture::new();
    let request = f.request();
    for bad in [
        json!({}),
        json!({(f.issuer.public_key().id().to_hex()): scope_hash(&ChioScope::default()).unwrap()}),
    ] {
        let mut changed = request.clone();
        changed["capability_trust_roots"] = bad.clone();
        assert_eq!(f.evaluate(&changed)["verdict"], "deny");
        let mut context = f.context();
        context["capability_trust_roots"] = bad;
        assert!(matches!(
            f.kernel.verify_capability_with_context(context.to_string()),
            Err(ChioMobileError::InvalidCapability { .. })
        ));
    }
    assert_eq!(f.evaluate(&request)["verdict"], "allow");
}

#[test]
fn full_proof_store_fails_closed() {
    let mut f = Fixture::new();
    let domain = authority();
    let mut cfg = config(&f.issuer, &domain);
    cfg["proof_nonce_capacity"] = json!(1);
    f.kernel = PortableKernel::new(cfg.to_string()).unwrap();
    f.domain = domain;
    let first = f.request();
    assert_eq!(f.evaluate(&first)["verdict"], "allow");
    let err = f.kernel.evaluate(f.request().to_string()).unwrap_err();
    assert!(matches!(err, ChioMobileError::ProofStoreUnavailable { .. }));
    f.refused(&first, "Replayed");
}

#[test]
fn request_naming_agent_id_is_refused() {
    let f = Fixture::new();
    let mut request = f.request();
    request["request"]["agent_id"] = json!(f.subject.public_key().id().to_hex());
    assert!(matches!(
        f.kernel.evaluate(request.to_string()),
        Err(ChioMobileError::InvalidJson { .. })
    ));
}

#[test]
fn malformed_pk1_across_the_binding_is_refused_without_panicking() {
    let f = Fixture::new();
    let valid = f.subject.public_key().to_text();
    let mut noncanonical = valid.clone();
    noncanonical.pop();
    noncanonical.push('='); // Padding is never part of canonical key text.
    let mut multibyte = valid.clone();
    // A decoder that slices the label before checking it must not split a code point.
    multibyte.replace_range(3..5, "é");
    assert_eq!(multibyte.len(), valid.len());
    let mut malformed = vec![
        multibyte,
        String::new(),
        "00".repeat(32),
        f.subject.public_key().id().to_hex(),
        "pk1.".into(),
        valid.replacen("pk1.", "pk2.", 1),
        valid.replacen("pk1.", "PK1.", 1),
        valid[4..].to_owned(),
        format!("{valid}="),
        format!(" {valid}"),
        format!("{valid}\n"),
        valid[..valid.len() - 1].to_owned(),
        format!("{valid}A"),
        noncanonical,
    ];
    for invalid in ["+", "/", "=", " ", "\0"] {
        let mut key = valid.clone();
        key.replace_range(4..5, invalid);
        malformed.push(key);
    }
    let request = f.request();
    for key in malformed {
        let mut cfg = config(&f.issuer, &authority());
        cfg["capability_issuers"] = json!([key]);
        assert!(matches!(
            PortableKernel::new(cfg.to_string()),
            Err(ChioMobileError::InvalidKey { .. })
        ));
        let mut changed = request.clone();
        changed["subject_key"] = json!(key);
        assert!(matches!(
            f.kernel.evaluate(changed.to_string()),
            Err(ChioMobileError::InvalidKey { .. })
        ));
    }
    assert_eq!(f.evaluate(&request)["verdict"], "allow");
}

#[test]
fn malformed_caller_proof_across_the_binding_is_refused_without_panicking() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use chio_kernel_core::subject_proof::MAX_CALLER_PROOF_TEXT_BYTES;
    let f = Fixture::new();
    let request = f.request();
    let valid = request["caller_proof"].as_str().unwrap();
    for bad in [
        String::new(),
        "A".into(),
        "+/=".into(),
        "e30".into(),
        format!("{valid}="),
        "A".repeat(MAX_CALLER_PROOF_TEXT_BYTES + 1),
        Base64UrlUnpadded::encode_string(br#"{"body":{},"body":{}}"#),
        Base64UrlUnpadded::encode_string(&[0xff]),
    ] {
        let mut changed = request.clone();
        changed["caller_proof"] = json!(bad);
        f.refused(&changed, "Malformed");
    }
    assert_eq!(f.evaluate(&request)["verdict"], "allow");
}

#[test]
fn empty_capability_issuer_set_is_refused_at_construction() {
    let mut cfg = config(&Keypair::generate(), &authority());
    cfg["capability_issuers"] = json!([]);
    assert!(matches!(
        PortableKernel::new(cfg.to_string()),
        Err(ChioMobileError::InvalidConfig { .. })
    ));
}

#[test]
fn stale_trusted_issuers_member_is_refused() {
    let f = Fixture::new();
    for (name, value) in [
        ("trusted_issuers", json!([f.issuer.public_key().to_text()])),
        ("trusted_issuers_hex", json!([])),
        ("now_secs", json!(ISSUED_AT)),
        ("clock_override_unix_secs", json!(ISSUED_AT)),
    ] {
        let mut cfg = config(&f.issuer, &authority());
        cfg[name] = value.clone();
        assert!(matches!(
            PortableKernel::new(cfg.to_string()),
            Err(ChioMobileError::InvalidConfig { .. })
        ));
        let mut request = f.request();
        request[name] = value.clone();
        assert!(matches!(
            f.kernel.evaluate(request.to_string()),
            Err(ChioMobileError::InvalidJson { .. })
        ));
        let mut context = f.context();
        context[name] = value;
        assert!(matches!(
            f.kernel.verify_capability_with_context(context.to_string()),
            Err(ChioMobileError::InvalidJson { .. })
        ));
    }
}

#[test]
fn second_kernel_with_the_same_replay_store_is_refused() {
    let issuer = Keypair::generate();
    let domain = authority();
    let cfg = config(&issuer, &domain).to_string();
    let first = PortableKernel::new(cfg.clone()).unwrap();
    for _ in 0..2 {
        assert!(
            matches!(PortableKernel::new(cfg.clone()), Err(ChioMobileError::InvalidConfig { message }) if message == "replay_store_in_use")
        );
    }
    drop(first);
    assert!(PortableKernel::new(cfg).is_ok());
}

#[test]
fn capability_issuer_listed_only_as_receipt_signer_is_untrusted() {
    let f = Fixture::new();
    let mut cfg = config(&Keypair::generate(), &authority());
    cfg["receipt_signers"] = json!([f.issuer.public_key().to_text()]);
    let other = PortableKernel::new(cfg.to_string()).unwrap();
    assert!(
        matches!(other.verify_capability(serde_json::to_string(&f.token).unwrap()), Err(ChioMobileError::InvalidCapability { message }) if message.contains("trusted authority"))
    );
}

#[test]
fn outputs_carry_key_ids_only() {
    let f = Fixture::new();
    let record = f
        .kernel
        .verify_capability_with_context(f.context().to_string())
        .unwrap();
    assert_eq!(record.subject_key_id, f.subject.public_key().id().to_hex());
    assert_eq!(record.issuer_key_id, f.issuer.public_key().id().to_hex());
    for id in [&record.subject_key_id, &record.issuer_key_id] {
        assert_eq!(id.len(), 64);
        assert!(id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }
    assert!(!format!("{record:?}").contains("pk1."));
    let response = f.kernel.evaluate(f.request().to_string()).unwrap();
    assert!(!response.contains("pk1."));
}

#[test]
fn seed_errors_do_not_echo_the_seed() {
    for len in [1, 31, 33, 64] {
        for err in [
            sign_receipt("{}".into(), String::new(), vec![0xab; len]).unwrap_err(),
            sign_receipt_relaying_trusted_body("{}".into(), vec![0xab; len]).unwrap_err(),
        ] {
            assert!(matches!(err, ChioMobileError::InvalidSeed { .. }));
            assert!(!err.to_string().contains("ab"));
            assert!(!err.to_string().contains("171"));
        }
    }
}

#[test]
fn neither_signer_accepts_an_unadmitted_receipt_subject() {
    let key = Keypair::generate();
    let mut body =
        make_receipt_body_with_content_hash(&key, chio_core_types::crypto::sha256_hex(b"{}"));
    body.subject = Some(Keypair::generate().public_key().id());
    let body = serde_json::to_string(&body).unwrap();
    for err in [
        sign_receipt(body.clone(), hex::encode(b"{}"), key.seed_bytes().to_vec()).unwrap_err(),
        sign_receipt_relaying_trusted_body(body.clone(), key.seed_bytes().to_vec()).unwrap_err(),
    ] {
        assert!(
            matches!(err, ChioMobileError::SigningFailed { message } if message.contains("admission"))
        );
    }
}

#[test]
fn attest_app_attest_rejects_bad_challenge_hex() {
    let err = attest_app_attest("app-key".to_string(), "not-hex".to_string()).unwrap_err();
    match err {
        ChioMobileError::InvalidHex { message } => {
            assert!(message.contains("App Attest challenge"));
        }
        other => panic!("expected InvalidHex, got {other:?}"),
    }
}

#[test]
fn attest_app_attest_returns_bound_challenge_envelope() {
    let raw = attest_app_attest("app-key".to_string(), "01020304".to_string()).unwrap();
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["schema"], "chio.mobile.app-attest.challenge.v1");
    assert_eq!(value["platform"], "app_attest");
    assert_eq!(value["key_id"], "app-key");
    assert_eq!(value["challenge_hex"], "01020304");
}

#[test]
fn verify_app_attest_evidence_rejects_malformed_cbor_fail_closed() {
    let err = verify_app_attest_evidence(
        "app-key".to_string(),
        "01020304".to_string(),
        "TEAMID1234.dev.chio.patient".to_string(),
        "00".to_string(),
        -1,
    )
    .unwrap_err();
    match err {
        ChioMobileError::AttestationRejected { message } => {
            assert!(message.contains("urn:chio:error:custody:app-attest-invalid-cbor"));
        }
        other => panic!("expected AttestationRejected, got {other:?}"),
    }
}

#[test]
fn attest_play_integrity_returns_bound_nonce_envelope() {
    let raw = attest_play_integrity("0x0102030405".to_string()).unwrap();
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["schema"], "chio.mobile.play-integrity.challenge.v1");
    assert_eq!(value["platform"], "play_integrity");
    assert_eq!(value["nonce_hex"], "0102030405");
}

#[test]
fn verify_play_integrity_evidence_rejects_bad_jws_fail_closed() {
    let err = verify_play_integrity_evidence(
        "not-a-jws".to_string(),
        "issuer-nonce-1".to_string(),
        "dev.chio.patient".to_string(),
        "chio-mobile-issuer".to_string(),
        r#"{"keys":[]}"#.to_string(),
    )
    .unwrap_err();
    match err {
        ChioMobileError::AttestationRejected { message } => {
            assert!(message.contains("urn:chio:error:custody:play-integrity-invalid-token"));
        }
        other => panic!("expected AttestationRejected, got {other:?}"),
    }
}

#[test]
fn inspect_mobile_receipt_envelopes_rejects_bad_json() {
    let err =
        inspect_mobile_receipt_envelopes("not-json".to_string(), "{}".to_string()).unwrap_err();
    assert!(matches!(err, ChioMobileError::AttestationRejected { .. }));
}

#[test]
fn inspect_mobile_receipt_envelopes_accepts_known_attestation_platform_shape() {
    let receipt_json = serde_json::json!({
        "schema": "chio.mobile.receipt.v1",
        "receipt_id": "mobile-receipt-1"
    })
    .to_string();
    let evidence_json = serde_json::json!({
        "schema": "chio.mobile.attestation-evidence.v1",
        "platform": "app_attest"
    })
    .to_string();

    let raw = inspect_mobile_receipt_envelopes(receipt_json, evidence_json).unwrap();
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["schema"], "chio.mobile.receipt-inspection.v1");
    assert_eq!(value["status"], "shape_only");
    assert_eq!(value["receipt_kind"], "trace_observation");
    assert_eq!(value["boundary_class"], "detect_only");
    assert_eq!(value["result"], "observed");
    assert_eq!(value["authoritative"], false);
    assert_eq!(value["authorized"], false);
    assert_eq!(value["platform"], "app_attest");
}

const REPEATED_KEY: &str = "urn:chio:error:attest:signed-json-invalid-input";

fn repeat_member(json: &str, member: &str) -> String {
    assert_eq!(json.matches(member).count(), 1, "{member} occurs once");
    json.replacen(member, &format!("{member},{member}"), 1)
}

fn assert_signed_input_refused<T: std::fmt::Debug>(
    result: Result<T, ChioMobileError>,
    context: &str,
) {
    match result {
        Err(ChioMobileError::InvalidJson { message }) => {
            assert_eq!(message, format!("{context}: {REPEATED_KEY}"));
        }
        other => panic!("{context}: expected InvalidJson, got {other:?}"),
    }
}

#[test]
fn entry_points_refuse_a_repeated_key_in_the_original_json() {
    let f = Fixture::new();
    let token_id = format!(r#""id":"{}""#, f.token.id);
    let request_json = f.request().to_string();
    f.kernel
        .evaluate(request_json.clone())
        .expect("evaluate without a repeated key");
    assert_signed_input_refused(
        f.kernel.evaluate(repeat_member(&request_json, &token_id)),
        "evaluate request",
    );
    let context_json = f.context().to_string();
    f.kernel
        .verify_capability_with_context(context_json.clone())
        .expect("verify without a repeated key");
    assert_signed_input_refused(
        f.kernel
            .verify_capability_with_context(repeat_member(&context_json, &token_id)),
        "verify capability request",
    );
    let token_json = serde_json::to_string(&f.token).unwrap();
    assert_signed_input_refused(
        f.kernel
            .verify_capability(repeat_member(&token_json, &token_id)),
        "capability token",
    );
    let keypair = Keypair::generate();
    let body = make_receipt_body(&keypair);
    let body_json = serde_json::to_string(&body).unwrap();
    let receipt_id = format!(r#""id":"{}""#, body.id);
    sign_receipt_relaying_trusted_body(body_json.clone(), keypair.seed_bytes().to_vec())
        .expect("sign without a repeated key");
    assert_signed_input_refused(
        sign_receipt_relaying_trusted_body(
            repeat_member(&body_json, &receipt_id),
            keypair.seed_bytes().to_vec(),
        ),
        "receipt body",
    );
    assert_signed_input_refused(
        sign_receipt(
            repeat_member(&body_json, &receipt_id),
            hex::encode(b"{}"),
            keypair.seed_bytes().to_vec(),
        ),
        "receipt body",
    );
}

fn exponent_member(json: &str, member: &str) -> String {
    assert_eq!(json.matches(member).count(), 1, "{member} occurs once");
    json.replacen(member, &format!("{member}e0"), 1)
}

#[test]
fn signed_entry_points_refuse_a_non_canonical_number() {
    let f = Fixture::new();
    let request = f.request();
    let issued = format!(r#""issued_at":{ISSUED_AT}"#);
    assert_eq!(f.evaluate(&request)["verdict"], "allow");

    for number in ["1e-07", "1.0E-7"] {
        let mut envelope = request.clone();
        envelope["request"]["arguments"] = json!({"threshold": 1e-7});
        prove(&mut envelope, &f.subject, &f.domain);
        let member = serde_json::to_string(&envelope["request"]["arguments"]).unwrap();
        let original = envelope.to_string();
        assert_eq!(original.matches(&member).count(), 1);
        let arguments = original.replacen(&member, &format!(r#"{{"threshold":{number}}}"#), 1);
        let response: Value = serde_json::from_str(
            &f.kernel
                .evaluate(arguments)
                .expect("unsigned argument exponent is accepted"),
        )
        .unwrap();
        assert_eq!(response["verdict"], "allow");
    }
    assert_signed_input_refused(
        f.kernel
            .evaluate(exponent_member(&request.to_string(), &issued)),
        "evaluate request",
    );
    let context_json = f.context().to_string();
    f.kernel
        .verify_capability_with_context(context_json.clone())
        .expect("verify with canonical numbers");
    assert_signed_input_refused(
        f.kernel
            .verify_capability_with_context(exponent_member(&context_json, &issued)),
        "verify capability request",
    );
    let token_json = serde_json::to_string(&f.token).unwrap();
    assert_signed_input_refused(
        f.kernel
            .verify_capability(exponent_member(&token_json, &issued)),
        "capability token",
    );
    let keypair = Keypair::generate();
    let body_json = serde_json::to_string(&make_receipt_body(&keypair)).unwrap();
    let timestamp = format!(r#""timestamp":{ISSUED_AT}"#);
    sign_receipt_relaying_trusted_body(body_json.clone(), keypair.seed_bytes().to_vec())
        .expect("sign with canonical numbers");
    assert_signed_input_refused(
        sign_receipt_relaying_trusted_body(
            exponent_member(&body_json, &timestamp),
            keypair.seed_bytes().to_vec(),
        ),
        "receipt body",
    );
    assert_signed_input_refused(
        sign_receipt(
            exponent_member(&body_json, &timestamp),
            hex::encode(b"{}"),
            keypair.seed_bytes().to_vec(),
        ),
        "receipt body",
    );
}

#[test]
fn json_entry_points_refuse_input_over_the_bound() {
    let f = Fixture::new();
    let oversized = " ".repeat(1024 * 1024 + 1);
    match f.kernel.evaluate(oversized.clone()) {
        Err(ChioMobileError::InvalidJson { message }) => assert_eq!(
            message,
            "evaluate request: urn:chio:error:attest:signed-json-too-large"
        ),
        other => panic!("expected InvalidJson, got {other:?}"),
    }
    match f.kernel.verify_capability(oversized) {
        Err(ChioMobileError::InvalidJson { message }) => assert_eq!(
            message,
            "capability token: urn:chio:error:attest:signed-json-too-large"
        ),
        other => panic!("expected InvalidJson, got {other:?}"),
    }
}

#[test]
fn bad_subject_signature_does_not_consume_the_nonce() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use chio_core_types::{
        canonical_json_bytes, crypto::sign_wrapped, signed_artifact::CHIO_DPOP_PROOF_SCHEMA,
    };
    use chio_kernel_core::subject_proof::DpopProof;

    let f = Fixture::new();
    let request = f.request();
    let bytes = Base64UrlUnpadded::decode_vec(request["caller_proof"].as_str().unwrap()).unwrap();
    let mut proof: DpopProof = serde_json::from_slice(&bytes).unwrap();
    let foreign = signer(&Keypair::generate(), AuthorityRole::Subject);
    let (outcome, _) = sign_wrapped(&foreign, CHIO_DPOP_PROOF_SCHEMA, &proof.body).unwrap();
    proof.signature = outcome.signature;
    let mut forged = request.clone();
    forged["caller_proof"] = json!(Base64UrlUnpadded::encode_string(
        &canonical_json_bytes(&proof).unwrap()
    ));
    f.refused(&forged, "Signature");
    assert_eq!(f.evaluate(&request)["verdict"], "allow");
}

#[test]
fn concurrent_evaluations_consume_one_subject_nonce_once() {
    let f = Fixture::new();
    let request = f.request().to_string();
    let barrier = std::sync::Barrier::new(2);
    let evaluate = || {
        barrier.wait();
        f.kernel.evaluate(request.clone())
    };
    let results = std::thread::scope(|scope| {
        let other = scope.spawn(evaluate);
        [evaluate(), other.join().unwrap()]
    });
    let mut accepted = 0;
    let mut replays = 0;
    for result in results {
        match result {
            Ok(response) => {
                assert_eq!(
                    serde_json::from_str::<Value>(&response).unwrap()["verdict"],
                    "allow"
                );
                accepted += 1;
            }
            Err(ChioMobileError::SubjectProofRefused { message })
                if message.contains("Replayed") =>
            {
                replays += 1
            }
            other => panic!("expected only acceptance and replay refusal, got {other:?}"),
        }
    }
    assert_eq!((accepted, replays), (1, 1));
}

#[test]
fn malformed_host_context_never_consumes_a_proof() {
    let f = Fixture::new();
    let request = f.request();
    for snapshot in [
        json!({"parent_token_id":" ", "parent_share_bps":10000}),
        json!({"parent_token_id":"parent", "parent_share_bps":10000,
            "admitted_children":[{"child_token_id":"child ", "share_bps":1}]}),
    ] {
        let mut changed = request.clone();
        changed["parent_budget_snapshots"] = json!([snapshot]);
        assert!(matches!(
            f.kernel.evaluate(changed.to_string()),
            Err(ChioMobileError::InvalidCapability { .. })
        ));
    }
    let mut changed = request.clone();
    changed["capability_trust_roots"]["0".repeat(64)] = json!(" ");
    assert!(matches!(
        f.kernel.evaluate(changed.to_string()),
        Err(ChioMobileError::InvalidCapability { .. })
    ));
    assert_eq!(f.evaluate(&request)["verdict"], "allow");
}
