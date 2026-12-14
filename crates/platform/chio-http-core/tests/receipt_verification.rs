//! Role-resolved receipt verification and its typed, unsigned result (N4a).

use chio_core_types::receipt::kinds::{
    BoundaryClass, ObservationOutcome, ReceiptKind, RedactionMode, ToolOrigin, TrustLevel,
};
use chio_core_types::receipt::receipt_body_ref;
use chio_core_types::{AuthorityRole, DisjointRoleKeys, RoleSigner};
use chio_http_core::{
    canonical_json_bytes, http_receipt_body_ref, sha256_hex, verify_chio_receipt,
    verify_http_receipt, AuthorizationLabel, HttpMethod, HttpReceipt, HttpReceiptBody, Keypair,
    ReceiptRefusal, ReceiptVerification, ReceiptVerifyError, RefusalReason, Verdict,
    VerificationLevel, CHIO_HTTP_RECEIPT_SCHEMA, HTTP_RECEIPT_BODY_REF_DOMAIN,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn kernel() -> Keypair {
    Keypair::from_seed(&[71; 32])
}

fn stranger() -> Keypair {
    Keypair::from_seed(&[72; 32])
}

fn receipt_signer(keypair: &Keypair) -> RoleSigner {
    RoleSigner::new(AuthorityRole::Receipt, std::sync::Arc::new(keypair.clone()))
}

fn receipt_keys() -> Result<DisjointRoleKeys, chio_core_types::Error> {
    DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, kernel().public_key())])
}

fn body(signer: &Keypair, request_id: &str) -> HttpReceiptBody {
    HttpReceiptBody {
        id: String::new(),
        request_id: request_id.into(),
        route_pattern: "/pets/{petId}".into(),
        method: HttpMethod::Get,
        caller_identity_hash: sha256_hex(b"caller"),
        session_id: None,
        verdict: Verdict::Allow,
        receipt_kind: ReceiptKind::MediatedDecision,
        boundary_class: BoundaryClass::Prevent,
        observation_outcome: None,
        tool_origin: ToolOrigin::CallerExecuted,
        redaction_mode: RedactionMode::None,
        actor_chain: Vec::new(),
        evidence: Vec::new(),
        response_status: 200,
        timestamp: 1_775_137_626,
        content_hash: sha256_hex(b"request"),
        policy_hash: sha256_hex(b"policy"),
        trust_level: TrustLevel::Mediated,
        capability_id: None,
        metadata: None,
        kernel_key: signer.public_key(),
    }
}

fn signed(signer: &Keypair, request_id: &str) -> Result<HttpReceipt, chio_core_types::Error> {
    HttpReceipt::sign(body(signer, request_id), &receipt_signer(signer))
}

fn observation(request_id: &str) -> HttpReceiptBody {
    let mut observation = body(&kernel(), request_id);
    observation.receipt_kind = ReceiptKind::AdvisoryEvaluation;
    observation.boundary_class = BoundaryClass::AdvisoryOnly;
    observation.observation_outcome = Some(ObservationOutcome::Observed);
    observation.trust_level = TrustLevel::Advisory;
    observation.tool_origin = ToolOrigin::HostExecutedUnmediated;
    observation.verdict = Verdict::Incomplete {
        reason: "operator observation".into(),
    };
    observation
}

fn has_boolean(value: &Value) -> bool {
    match value {
        Value::Bool(_) => true,
        Value::Array(items) => items.iter().any(has_boolean),
        Value::Object(members) => members.values().any(has_boolean),
        _ => false,
    }
}

#[test]
fn verify_response_binds_the_body_ref_of_the_verified_receipt() -> TestResult {
    let receipt = signed(&kernel(), "bind")?;
    let keys = receipt_keys()?;
    let verified = verify_http_receipt(&receipt, &keys)?;
    let result = ReceiptVerification::signature_verified(&verified);

    let mut expected = Sha256::new();
    expected.update(b"chio.http-receipt-body-ref.v1\0");
    expected.update(canonical_json_bytes(&receipt.body())?);
    let expected: [u8; 32] = expected.finalize().into();
    assert_eq!(
        HTTP_RECEIPT_BODY_REF_DOMAIN,
        b"chio.http-receipt-body-ref.v1\0"
    );
    assert_eq!(result.artifact_digest().as_bytes(), &expected);
    assert_eq!(result.artifact_digest(), http_receipt_body_ref(&receipt)?);

    let chio = receipt.to_chio_receipt(&receipt_signer(&kernel()))?;
    let verified = verify_chio_receipt(&chio, &keys)?;
    let result = ReceiptVerification::signature_verified_chio(&verified);
    let mut expected = Sha256::new();
    expected.update(b"chio.kernel.receipt-body-ref.v1\0");
    expected.update(canonical_json_bytes(&chio.body())?);
    let expected: [u8; 32] = expected.finalize().into();
    assert_eq!(result.artifact_digest().as_bytes(), &expected);
    assert_eq!(result.artifact_digest(), receipt_body_ref(&chio)?);
    Ok(())
}

#[test]
fn verify_response_digest_is_equal_for_two_signings_of_one_body() -> TestResult {
    let first = signed(&kernel(), "hedged")?;
    let second = signed(&kernel(), "hedged")?;
    let keys = receipt_keys()?;
    let first = ReceiptVerification::signature_verified(&verify_http_receipt(&first, &keys)?);
    let second = ReceiptVerification::signature_verified(&verify_http_receipt(&second, &keys)?);
    assert_eq!(first.artifact_digest(), second.artifact_digest());
    Ok(())
}

#[test]
fn verify_response_for_one_receipt_does_not_carry_the_digest_of_another() -> TestResult {
    let receipt_a = signed(&kernel(), "receipt-a")?;
    let receipt_b = signed(&kernel(), "receipt-b")?;
    let keys = receipt_keys()?;
    let response_a =
        ReceiptVerification::signature_verified(&verify_http_receipt(&receipt_a, &keys)?);
    let ref_b = http_receipt_body_ref(&receipt_b)?;
    // A client comparing the response digest with its own ref of B rejects A's response.
    assert_ne!(response_a.artifact_digest(), ref_b);
    assert_eq!(
        response_a.artifact_digest(),
        http_receipt_body_ref(&receipt_a)?
    );
    Ok(())
}

#[test]
fn chio_verify_and_receipts_verify_name_different_artifact_schemas() -> TestResult {
    let receipt = signed(&kernel(), "schemas")?;
    let chio = receipt.to_chio_receipt(&receipt_signer(&kernel()))?;
    let keys = receipt_keys()?;
    let http = ReceiptVerification::signature_verified(&verify_http_receipt(&receipt, &keys)?);
    let core = ReceiptVerification::signature_verified_chio(&verify_chio_receipt(&chio, &keys)?);
    assert_eq!(http.artifact_schema(), CHIO_HTTP_RECEIPT_SCHEMA);
    assert_eq!(core.artifact_schema(), "chio.receipt.v1");
    assert_ne!(http.artifact_schema(), core.artifact_schema());
    assert_ne!(http.artifact_digest(), core.artifact_digest());
    Ok(())
}

#[test]
fn receipt_verification_uses_the_resolved_key_not_the_embedded_key() -> TestResult {
    let keys = receipt_keys()?;
    // A valid signature by the key the receipt embeds is refused when that key is not pinned.
    let self_signed = signed(&stranger(), "self-signed")?;
    let stranger_pin =
        DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, stranger().public_key())])?;
    verify_http_receipt(&self_signed, &stranger_pin)?;
    assert!(matches!(
        verify_http_receipt(&self_signed, &keys),
        Err(ReceiptVerifyError::UntrustedSigner)
    ));
    let chio = self_signed.to_chio_receipt(&receipt_signer(&stranger()))?;
    assert!(matches!(
        verify_chio_receipt(&chio, &keys),
        Err(ReceiptVerifyError::UntrustedSigner)
    ));

    let receipt = signed(&kernel(), "pinned")?;
    let verified = verify_http_receipt(&receipt, &keys)?;
    assert_eq!(verified.signer(), kernel().public_key().id());
    Ok(())
}

#[test]
fn verify_refuses_a_capability_issuer_as_receipt_signer() -> TestResult {
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Capability, kernel().public_key())])?;
    let receipt = signed(&kernel(), "capability-key")?;
    let error = verify_http_receipt(&receipt, &keys)
        .err()
        .ok_or("capability key verified a receipt")?;
    assert_eq!(RefusalReason::from(&error), RefusalReason::SignerUntrusted);
    Ok(())
}

#[test]
fn verify_refuses_a_tampered_receipt() -> TestResult {
    let mut receipt = signed(&kernel(), "tampered")?;
    receipt.route_pattern = "/admin".into();
    let error = verify_http_receipt(&receipt, &receipt_keys()?)
        .err()
        .ok_or("tampered receipt verified")?;
    assert_eq!(RefusalReason::from(&error), RefusalReason::SignatureInvalid);
    Ok(())
}

#[test]
fn allow_receipt_with_empty_content_hash_is_refused() -> TestResult {
    let mut allow = body(&kernel(), "unbound-allow");
    allow.content_hash = String::new();
    let receipt = HttpReceipt::sign(allow, &receipt_signer(&kernel()))?;
    assert!(receipt.is_allowed());
    assert!(matches!(
        verify_http_receipt(&receipt, &receipt_keys()?),
        Err(ReceiptVerifyError::ParameterHashMismatch)
    ));

    let mut deny = body(&kernel(), "unbound-deny");
    deny.content_hash = String::new();
    deny.verdict = Verdict::deny("request body exceeds limit", "body-limit");
    let receipt = HttpReceipt::sign(deny, &receipt_signer(&kernel()))?;
    verify_http_receipt(&receipt, &receipt_keys()?)?;
    Ok(())
}

#[test]
fn refused_verification_is_never_http_200() {
    for reason in [
        RefusalReason::SignatureInvalid,
        RefusalReason::SignerUntrusted,
        RefusalReason::RoleMismatch,
        RefusalReason::ReceiptIdMismatch,
        RefusalReason::ParameterHashMismatch,
        RefusalReason::NotAuthoritative,
        RefusalReason::ExpectedDecisionMismatch,
        RefusalReason::ExpectedCapabilityMismatch,
    ] {
        assert_eq!(ReceiptRefusal::new(reason, None).http_status(), 422);
    }
}

#[test]
fn verification_result_is_typed_and_never_archive_verified() -> TestResult {
    let mut advisory = observation("observed");
    advisory.metadata = Some(serde_json::json!({ "checkpoint_ref": "checkpoint-1" }));
    let keys = receipt_keys()?;
    for receipt in [
        signed(&kernel(), "typed")?,
        HttpReceipt::sign(advisory, &receipt_signer(&kernel()))?,
    ] {
        let result =
            ReceiptVerification::signature_verified(&verify_http_receipt(&receipt, &keys)?);
        assert_eq!(result.level(), VerificationLevel::SignatureVerified);
        let json = serde_json::to_value(&result)?;
        assert!(!has_boolean(&json), "boolean member in {json}");
        assert_eq!(json["level"], "signature-verified");
        assert!(!json.to_string().contains("archive-verified"));
    }

    let refusal = serde_json::to_value(ReceiptRefusal::new(RefusalReason::SignerUntrusted, None))?;
    assert!(!has_boolean(&refusal));
    assert_eq!(refusal["error"], "chio_receipt_refused");
    assert_eq!(refusal["reason"], "signer_untrusted");
    assert!(refusal.get("artifact_digest").is_none());
    Ok(())
}

#[test]
fn verified_observation_does_not_authorize() -> TestResult {
    let receipt = HttpReceipt::sign(observation("observation"), &receipt_signer(&kernel()))?;
    let result =
        ReceiptVerification::signature_verified(&verify_http_receipt(&receipt, &receipt_keys()?)?);
    assert_eq!(result.authorization(), AuthorizationLabel::DoesNotAuthorize);
    assert_eq!(serde_json::to_value(&result)?["decision"], "observed");
    Ok(())
}
