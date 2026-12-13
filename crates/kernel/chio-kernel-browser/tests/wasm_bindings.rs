#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Exercise the exported binding with original JSON and genuine role signatures.
use chio_core_types::{
    capability::{
        attenuation::scope_hash,
        scope::{ChioScope, Operation, ToolGrant},
        token::{CapabilityToken, CapabilityTokenBody},
    },
    crypto::{AuthorityRole, Keypair},
    receipt::body::ChioReceipt,
    rng::Rng as _,
};
use chio_kernel_browser::{
    wasm::{sign_receipt, sign_receipt_relaying_trusted_body, PortableKernel},
    BrowserClock, ToolCallRequestJson, WebCryptoRng,
};
use chio_kernel_core::Clock;
use serde_json::{json, Value};
use serde_wasm_bindgen::from_value;
use wasm_bindgen::JsValue;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

#[path = "support/invalid.rs"]
mod invalid;
#[path = "support/proof.rs"]
mod proof;
#[path = "support/receipt.rs"]
mod receipt;

wasm_bindgen_test_configure!(run_in_browser);

const STORE: &str = "df287a1e-8462-4397-842c-472c0e433aab";
const NONCE: &str = "wasm-proof-nonce-001";

fn settings(issuer: &Keypair) -> Value {
    json!({
        "capability_issuers": [issuer.public_key().to_text()],
        "proof_replay_authority": proof::authority(STORE),
    })
}

struct Case {
    kernel: PortableKernel,
    subject: Keypair,
    now: u64,
    token: CapabilityToken,
    roots: Value,
}

impl Case {
    fn new() -> Self {
        let issuer = Keypair::generate();
        let subject = Keypair::generate();
        let kernel = PortableKernel::new(&settings(&issuer).to_string()).unwrap();
        let now = BrowserClock.unix_millis().unwrap().as_secs();
        let scope = ChioScope {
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
            ..ChioScope::default()
        };
        let roots = json!({ (issuer.public_key().id().to_hex()): scope_hash(&scope).unwrap() });
        let body = CapabilityTokenBody {
            id: "cap-wasm-1".into(),
            issuer: issuer.public_key().id(),
            subject: subject.public_key().id(),
            scope,
            issued_at: now,
            expires_at: now + 300,
            delegation_chain: vec![],
            aggregate_invocation_budget: None,
        };
        let token =
            CapabilityToken::sign(body, &proof::role(&issuer, AuthorityRole::Capability)).unwrap();
        Self {
            kernel,
            subject,
            now,
            token,
            roots,
        }
    }

    fn request(&self, signer: &Keypair, arguments: Value, nonce: &str) -> Value {
        let request = ToolCallRequestJson {
            request_id: "req-wasm".into(),
            server_id: "srv-a".into(),
            tool_name: "echo".into(),
            arguments,
            governed_intent: None,
            approval_token: None,
            approval_tokens: vec![],
            threshold_approval_proposal: None,
            supplemental_authorization: None,
        };
        let proof = proof::sign_subject_proof(
            signer,
            proof::authority(STORE),
            &self.token.id,
            &request,
            nonce,
            self.now + 1,
        )
        .unwrap();
        json!({
            "request": request, "capability": self.token,
            "subject_key": self.subject.public_key().to_text(),
            "caller_proof": proof, "capability_trust_roots": self.roots,
        })
    }

    fn input(&self) -> Value {
        self.request(&self.subject, json!({"msg":"hello"}), NONCE)
    }

    fn context(&self) -> String {
        json!({"token":self.token, "capability_trust_roots":self.roots}).to_string()
    }
}

fn error_code(error: JsValue) -> String {
    from_value::<Value>(error).unwrap()["code"]
        .as_str()
        .unwrap()
        .into()
}

#[wasm_bindgen_test]
fn evaluate_round_trip() {
    let c = Case::new();
    let verdict: Value = from_value(c.kernel.evaluate(&c.input().to_string()).unwrap()).unwrap();
    assert_eq!(verdict["capability_verdict"], "allow");
    assert_eq!(verdict["verdict"], "pending_approval");
    assert_eq!(verdict["authorized"], false);
    assert_eq!(verdict["authorization_basis"], "capability_only");
    assert_eq!(verdict["guards_evaluated"], false);
    assert_eq!(verdict["matched_grant_index"], 0);
    assert_eq!(verdict["capability_id"], c.token.id);
    assert_eq!(
        verdict["subject_key_id"],
        c.subject.public_key().id().to_hex()
    );
    assert_eq!(verdict["issuer_key_id"], c.token.issuer.to_hex());
    assert!(!verdict.to_string().contains("pk1."));
}

#[wasm_bindgen_test]
fn evaluate_without_subject_proof_is_refused() {
    let c = Case::new();
    for missing in ["caller_proof", "subject_key"] {
        let mut input = c.input();
        input.as_object_mut().unwrap().remove(missing);
        assert_eq!(
            error_code(c.kernel.evaluate(&input.to_string()).unwrap_err()),
            "subject_proof_required"
        );
    }
}

#[wasm_bindgen_test]
fn subject_proof_under_another_key_is_refused() {
    let c = Case::new();
    let input = c.request(&Keypair::generate(), json!({"msg":"hello"}), NONCE);
    assert_eq!(
        error_code(c.kernel.evaluate(&input.to_string()).unwrap_err()),
        "subject_proof_refused"
    );
}

#[wasm_bindgen_test]
fn replayed_subject_proof_is_refused() {
    let c = Case::new();
    let input = c.input().to_string();
    c.kernel.evaluate(&input).unwrap();
    assert_eq!(
        error_code(c.kernel.evaluate(&input).unwrap_err()),
        "subject_proof_refused"
    );
}

#[wasm_bindgen_test]
fn request_naming_agent_id_is_refused() {
    let c = Case::new();
    let mut input = c.input();
    input["request"][invalid::CALLER_ID] = json!(c.token.subject);
    assert_eq!(
        error_code(c.kernel.evaluate(&input.to_string()).unwrap_err()),
        "invalid_json_input"
    );
}

#[wasm_bindgen_test]
fn malformed_pk1_across_the_binding_is_refused_without_panicking() {
    let c = Case::new();
    let mut input = c.input();
    for malformed in invalid::malformed_keys(&c.subject.public_key().to_text()) {
        input["subject_key"] = json!(malformed);
        assert_eq!(
            error_code(c.kernel.evaluate(&input.to_string()).unwrap_err()),
            "invalid_key"
        );
        for field in ["capability_issuers", "receipt_signers"] {
            let mut value = settings(&c.subject);
            value[field] = json!([malformed]);
            let error = PortableKernel::new(&value.to_string()).err().unwrap();
            assert_eq!(error_code(error), "invalid_key");
        }
    }
}

#[wasm_bindgen_test]
fn malformed_caller_proof_across_the_binding_is_refused_without_panicking() {
    let c = Case::new();
    let mut input = c.input();
    for text in ["=", "_", "e30", "é"] {
        input["caller_proof"] = json!(text);
        assert_eq!(
            error_code(c.kernel.evaluate(&input.to_string()).unwrap_err()),
            "subject_proof_refused"
        );
    }
}

#[wasm_bindgen_test]
fn exported_api_has_no_clock_parameter() {
    let _: fn(&str) -> Result<PortableKernel, JsValue> = PortableKernel::new;
    let _: fn(&PortableKernel, &str) -> Result<JsValue, JsValue> = PortableKernel::evaluate;
    let _: fn(&PortableKernel, &str) -> Result<JsValue, JsValue> =
        PortableKernel::verify_capability;
    let _: fn(&PortableKernel, &str) -> Result<JsValue, JsValue> =
        PortableKernel::verify_capability_with_context;
    let _: fn(&PortableKernel, &str) -> Result<JsValue, JsValue> = PortableKernel::verify_receipt;
}

#[wasm_bindgen_test]
fn sign_receipt_uses_webcrypto_seed() {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    WebCryptoRng::try_new()
        .unwrap()
        .fill_bytes(seed.as_mut())
        .unwrap();
    let signer = Keypair::from_seed(&seed).public_key();
    let input =
        json!({"body":receipt::signable_body().unwrap(), "canonical_content":receipt::CONTENT});
    let signed = sign_receipt(&input.to_string(), seed.as_mut()).unwrap();
    assert!(seed.iter().all(|b| *b == 0));
    let text = js_sys::Reflect::get(&signed, &"receipt_json".into())
        .unwrap()
        .as_string()
        .unwrap();
    let receipt: ChioReceipt = serde_json::from_str(&text).unwrap();
    assert!(receipt.verify_signature(&signer).unwrap());
}

#[wasm_bindgen_test]
fn sign_receipt_refuses_without_canonical_content() {
    let input = json!({"body":receipt::signable_body().unwrap()});
    let mut seed = [6; 32];
    assert_eq!(
        error_code(sign_receipt(&input.to_string(), &mut seed).unwrap_err()),
        "canonical_content_required"
    );
    assert_eq!(seed, [0; 32]);
}

#[wasm_bindgen_test]
fn verify_capability_rejects_untrusted_issuer() {
    let c = Case::new();
    let other = Keypair::generate();
    let mut body = c.token.body();
    body.issuer = other.public_key().id();
    let token =
        CapabilityToken::sign(body, &proof::role(&other, AuthorityRole::Capability)).unwrap();
    let err = c
        .kernel
        .verify_capability(&serde_json::to_string(&token).unwrap())
        .unwrap_err();
    assert_eq!(error_code(err), "capability_verification_failed");
}

#[wasm_bindgen_test]
fn evaluate_rejects_malformed_json() {
    assert_eq!(
        error_code(Case::new().kernel.evaluate("{").unwrap_err()),
        "invalid_json_input"
    );
}

#[wasm_bindgen_test]
fn web_crypto_rng_fills_buffers_larger_than_one_quota() {
    let mut buffer = vec![0u8; 200_000];
    WebCryptoRng::try_new()
        .unwrap()
        .fill_bytes(&mut buffer)
        .unwrap();
    for tail in [&buffer[65_536..131_072], &buffer[131_072..]] {
        assert!(tail.iter().any(|byte| *byte != 0), "chunk left zero-filled");
    }
}
fn repeat_member(text: &str, member: &str) -> String {
    assert_eq!(text.matches(member).count(), 1, "{member} occurs once");
    text.replacen(member, &format!("{member},{member}"), 1)
}

fn exponent_member(text: &str, member: &str) -> String {
    assert_eq!(text.matches(member).count(), 1, "{member} occurs once");
    text.replacen(member, &format!("{member}e0"), 1)
}

fn assert_signed_input_refused(result: Result<JsValue, JsValue>, label: &str) {
    let error: Value = from_value(result.unwrap_err()).unwrap();
    assert_eq!(error["code"], "invalid_json_input");
    assert_eq!(
        error["message"],
        format!("{label}: urn:chio:error:attest:signed-json-invalid-input")
    );
}

#[wasm_bindgen_test]
fn entry_points_refuse_a_repeated_key_in_the_original_json() {
    let c = Case::new();
    let token_id = r#""id":"cap-wasm-1""#;
    let request = c.input().to_string();
    let token = serde_json::to_string(&c.token).unwrap();
    let context = c.context();
    c.kernel.evaluate(&request).unwrap();
    c.kernel.verify_capability(&token).unwrap();
    c.kernel.verify_capability_with_context(&context).unwrap();
    assert_signed_input_refused(
        c.kernel.evaluate(&repeat_member(&request, token_id)),
        "evaluate request",
    );
    assert_signed_input_refused(
        c.kernel.verify_capability(&repeat_member(&token, token_id)),
        "verify_capability token",
    );
    assert_signed_input_refused(
        c.kernel
            .verify_capability_with_context(&repeat_member(&context, token_id)),
        "verify_capability request",
    );
}

#[wasm_bindgen_test]
fn signed_entry_points_refuse_a_non_canonical_number() {
    let c = Case::new();
    let request = c.input().to_string();
    c.kernel.evaluate(&request).unwrap();
    for number in ["1e-07", "1.0E-7"] {
        let nonce = format!("wasm-number-nonce-{number}");
        let mut input = c.request(&c.subject, json!({"threshold":1e-7}), &nonce);
        input["request"]["arguments"] = json!({"threshold":"replace"});
        let text = input.to_string().replace("\"replace\"", number);
        let verdict: Value = from_value(c.kernel.evaluate(&text).unwrap()).unwrap();
        assert_eq!(verdict["capability_verdict"], "allow");
    }
    let member = format!(r#""issued_at":{}"#, c.now);
    let token = serde_json::to_string(&c.token).unwrap();
    assert_signed_input_refused(
        c.kernel.evaluate(&exponent_member(&request, &member)),
        "evaluate request",
    );
    assert_signed_input_refused(
        c.kernel
            .verify_capability(&exponent_member(&token, &member)),
        "verify_capability token",
    );
    assert_signed_input_refused(
        c.kernel
            .verify_capability_with_context(&exponent_member(&c.context(), &member)),
        "verify_capability request",
    );
}

#[wasm_bindgen_test]
fn receipt_signers_refuse_repeated_keys_and_noncanonical_numbers() {
    let body = receipt::signable_body().unwrap();
    let stamp = format!(r#""timestamp":{}"#, body.timestamp);
    let public = json!({"body":body,"canonical_content":receipt::CONTENT}).to_string();
    let relay = json!({"body":body}).to_string();
    sign_receipt(&public, &mut [9; 32]).unwrap();
    sign_receipt_relaying_trusted_body(&relay, &mut [9; 32]).unwrap();
    for text in [
        repeat_member(&public, &stamp),
        exponent_member(&public, &stamp),
    ] {
        let mut seed = [9; 32];
        assert_signed_input_refused(sign_receipt(&text, &mut seed), "sign_receipt body");
        assert_eq!(seed, [0; 32]);
    }
    for text in [
        repeat_member(&relay, &stamp),
        exponent_member(&relay, &stamp),
    ] {
        let mut seed = [9; 32];
        assert_signed_input_refused(
            sign_receipt_relaying_trusted_body(&text, &mut seed),
            "sign_receipt_relaying_trusted_body body",
        );
        assert_eq!(seed, [0; 32]);
    }
}
