use chio_core_types::Keypair;
use chio_secret_broker::capability::{issue_capability, verify_capability};
use chio_secret_broker::proof::{body_digest, issue_request_proof, verify_request_proof};
use chio_secret_broker::protocol::{
    decode_execute_request, AttemptConsumption, BrokerCapabilityBody, BrokerDestination,
    BrokerExecuteRequest, BrokerRequest, CallerOptions, CredentialRef, HeaderField, ProofBinding,
    ProofMode, RedirectPolicy, RequestConstraints, BROKER_CAPABILITY_SCHEMA, BROKER_EXECUTE_SCHEMA,
    MAX_WIRE_BYTES,
};
use chio_secret_broker::BrokerError;
use chio_test_support::prelude::*;

fn fixture() -> (Keypair, Keypair, BrokerExecuteRequest) {
    let issuer = Keypair::from_seed(&[1; 32]);
    let caller = Keypair::from_seed(&[2; 32]);
    let destination = BrokerDestination::parse("https://example.com/v1?x=1", "post", false)
        .test_expect("destination");
    let request = BrokerRequest {
        destination: destination.clone(),
        headers: vec![
            HeaderField::normalized("content-type", b"application/json").test_expect("header")
        ],
        body: b"payload".to_vec(),
        approved_preview_sha256: None,
        options: CallerOptions {
            timeout_ms: 500,
            streaming: false,
            response_limit_bytes: 1024,
        },
    };
    let issuer_backend = issuer.clone();
    let capability = issue_capability(
        BrokerCapabilityBody {
            schema: BROKER_CAPABILITY_SCHEMA.to_string(),
            issuer: issuer.public_key(),
            capability_id: "broker-capability".to_string(),
            parent_capability_id: "parent-capability".to_string(),
            subject: caller.public_key().id(),
            audience: "broker-service".to_string(),
            issued_at_unix_seconds: 10,
            not_before_unix_seconds: 10,
            expires_at_unix_seconds: 100,
            credential: CredentialRef {
                provider: "generic-https".to_string(),
                credential_id: "credential-a".to_string(),
                version: 1,
            },
            provider_adapter_id: "generic-bearer".to_string(),
            provider_adapter_version: 1,
            destination,
            constraints: RequestConstraints {
                allowed_caller_headers: vec!["content-type".to_string()],
                provider_owned_headers: vec!["authorization".to_string()],
                maximum_body_bytes: 1024,
                required_body_sha256: body_digest(&request.body),
                required_preview_sha256: None,
                redirect_policy: RedirectPolicy::Disabled,
                maximum_response_bytes: 1024,
                streaming_allowed: false,
                maximum_timeout_ms: 500,
            },
            broker_quota_key_id: "broker-quota".to_string(),
            maximum_executions: 2,
            consumption: AttemptConsumption::CaptureBeforeDispatch,
            revocation_id: "broker-revocation".to_string(),
            proof: ProofBinding {
                mode: ProofMode::PublicKey,
                nonce_ttl_seconds: 30,
            },
        },
        &issuer_backend,
        true,
    )
    .test_expect("capability");
    let proof = issue_request_proof(
        &capability,
        &request,
        "nonce-abcdefghijkl".to_string(),
        20,
        &caller,
    )
    .test_expect("proof");
    (
        issuer,
        caller,
        BrokerExecuteRequest {
            schema: BROKER_EXECUTE_SCHEMA.to_string(),
            invocation_id: "invocation-a".to_string(),
            capability,
            proof,
            request,
            keys: chio_secret_broker::protocol::SubjectKey::new(
                caller.public_key().id(),
                caller.public_key(),
            )
            .test_expect("subject key"),
        },
    )
}

#[test]
fn canonical_wire_round_trip_and_unknown_field_rejection() {
    let (_, _, request) = fixture();
    let bytes = serde_json::to_vec(&request).test_expect("encode");
    assert_eq!(
        decode_execute_request(&bytes).test_expect("decode"),
        request
    );
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).test_expect("value");
    value["unknown"] = serde_json::json!(true);
    malformed_shape(decode_execute_request(
        &serde_json::to_vec(&value).test_expect("encode"),
    ));
}

#[test]
fn capability_and_proof_reject_single_field_tampering() {
    let (issuer, _, request) = fixture();
    verify_capability(
        &request.capability,
        &issuer.public_key(),
        "broker-service",
        20,
        true,
    )
    .test_expect("capability");
    verify_request_proof(
        &request.proof,
        &request.capability,
        subject_key(&request),
        &request.request,
        20,
        1,
    )
    .test_expect("proof");

    let mut changed = request.clone();
    changed.request.options.timeout_ms = 499;
    denied(
        verify_request_proof(
            &changed.proof,
            &changed.capability,
            subject_key(&changed),
            &changed.request,
            20,
            1,
        ),
        PROOF_UNBOUND,
    );

    let mut changed = request;
    changed.capability.body.credential.version = 2;
    denied(
        verify_capability(
            &changed.capability,
            &issuer.public_key(),
            "broker-service",
            20,
            true,
        ),
        CAPABILITY_SIGNATURE,
    );
}

#[test]
fn destination_rejects_userinfo_before_valid_normalization() {
    assert!(matches!(
        BrokerDestination::parse(
            "https://attacker@example.com:443/v1/items?b=2&a=1",
            "post",
            false,
        ),
        Err(BrokerError::InvalidRequest(message))
            if message == "destination cannot contain userinfo or a fragment"
    ));
    let normalized =
        BrokerDestination::parse("https://EXAMPLE.COM:443/v1/items?b=2&a=1", "post", false)
            .test_expect("destination");
    assert_eq!(normalized.normalized_host, "example.com");
    assert_eq!(normalized.explicit_port, 443);
    assert_eq!(normalized.method, "POST");
    assert_eq!(normalized.exact_path_and_query, "/v1/items?b=2&a=1");
}

#[test]
fn capability_signature_rejects_each_bound_field_tamper() {
    let (issuer, _, request) = fixture();
    let original = serde_json::to_value(&request.capability).test_expect("value");
    let mutations = [
        (
            "/body/schema",
            serde_json::json!("chio.broker-capability.tampered"),
        ),
        (
            "/body/issuer",
            serde_json::json!(Keypair::from_seed(&[9; 32]).public_key()),
        ),
        (
            "/body/capabilityId",
            serde_json::json!("broker-capability-mutated"),
        ),
        (
            "/body/parentCapabilityId",
            serde_json::json!("parent-mutated"),
        ),
        (
            "/body/subject",
            serde_json::json!(Keypair::from_seed(&[8; 32]).public_key().id()),
        ),
        ("/body/audience", serde_json::json!("other-audience")),
        ("/body/issuedAtUnixSeconds", serde_json::json!(9)),
        ("/body/notBeforeUnixSeconds", serde_json::json!(11)),
        ("/body/expiresAtUnixSeconds", serde_json::json!(101)),
        (
            "/body/credential/provider",
            serde_json::json!("other-provider"),
        ),
        (
            "/body/credential/credentialId",
            serde_json::json!("credential-b"),
        ),
        ("/body/credential/version", serde_json::json!(2)),
        (
            "/body/providerAdapterId",
            serde_json::json!("other-adapter"),
        ),
        ("/body/providerAdapterVersion", serde_json::json!(2)),
        (
            "/body/destination/normalizedHost",
            serde_json::json!("other.example"),
        ),
        ("/body/destination/explicitPort", serde_json::json!(8443)),
        (
            "/body/destination/exactPathAndQuery",
            serde_json::json!("/other"),
        ),
        ("/body/destination/method", serde_json::json!("PUT")),
        (
            "/body/constraints/maximumBodyBytes",
            serde_json::json!(1000),
        ),
        (
            "/body/constraints/requiredBodySha256",
            serde_json::json!("f".repeat(64)),
        ),
        (
            "/body/constraints/requiredPreviewSha256",
            serde_json::json!("e".repeat(64)),
        ),
        (
            "/body/constraints/maximumResponseBytes",
            serde_json::json!(1000),
        ),
        (
            "/body/constraints/streamingAllowed",
            serde_json::json!(true),
        ),
        ("/body/constraints/maximumTimeoutMs", serde_json::json!(499)),
        ("/body/brokerQuotaKeyId", serde_json::json!("other-quota")),
        ("/body/maximumExecutions", serde_json::json!(3)),
        ("/body/revocationId", serde_json::json!("other-revocation")),
        ("/body/proof/nonceTtlSeconds", serde_json::json!(29)),
    ];
    for (pointer, replacement) in mutations {
        let mut value = original.clone();
        *value.pointer_mut(pointer).test_expect("pointer") = replacement;
        let mutated = serde_json::from_value(value).test_expect("mutated capability");
        let result = verify_capability(&mutated, &issuer.public_key(), "broker-service", 20, true);
        match pointer {
            "/body/schema" => invalid(result, "unsupported broker capability schema"),
            "/body/issuer" | "/body/audience" => denied(result, CAPABILITY_TRUST),
            _ => denied(result, CAPABILITY_SIGNATURE),
        }
    }
}

#[test]
fn proof_rejects_body_path_header_option_key_stale_and_future_changes() {
    let (_, _, request) = fixture();
    let proof = &request.proof;

    let mut changed = request.request.clone();
    changed.body.push(0);
    denied(
        verify_request_proof(
            proof,
            &request.capability,
            subject_key(&request),
            &changed,
            20,
            1,
        ),
        PROOF_UNBOUND,
    );

    let mut changed = request.request.clone();
    changed.destination.exact_path_and_query = "/v1?x=2".to_string();
    denied(
        verify_request_proof(
            proof,
            &request.capability,
            subject_key(&request),
            &changed,
            20,
            1,
        ),
        PROOF_UNBOUND,
    );

    let mut changed = request.request.clone();
    changed.headers[0].value = b"text/plain".to_vec();
    denied(
        verify_request_proof(
            proof,
            &request.capability,
            subject_key(&request),
            &changed,
            20,
            1,
        ),
        PROOF_UNBOUND,
    );

    let mut changed = request.request.clone();
    changed.headers.clear();
    denied(
        verify_request_proof(
            proof,
            &request.capability,
            subject_key(&request),
            &changed,
            20,
            1,
        ),
        PROOF_UNBOUND,
    );

    let mut changed = request.request.clone();
    changed.headers.push(
        HeaderField::normalized("x-caller", b"added").test_expect("additional normalized header"),
    );
    changed
        .headers
        .sort_by(|left, right| left.name.cmp(&right.name));
    denied(
        verify_request_proof(
            proof,
            &request.capability,
            subject_key(&request),
            &changed,
            20,
            1,
        ),
        PROOF_UNBOUND,
    );

    let mut changed = request.request.clone();
    changed.options.streaming = true;
    denied(
        verify_request_proof(
            proof,
            &request.capability,
            subject_key(&request),
            &changed,
            20,
            1,
        ),
        PROOF_UNBOUND,
    );

    let mut changed = request.request.clone();
    changed.options.timeout_ms = 499;
    denied(
        verify_request_proof(
            proof,
            &request.capability,
            subject_key(&request),
            &changed,
            20,
            1,
        ),
        PROOF_UNBOUND,
    );

    let mut wrong_key = request.proof.clone();
    wrong_key.body.signer = Keypair::from_seed(&[9; 32]).public_key().id();
    denied(
        verify_request_proof(
            &wrong_key,
            &request.capability,
            subject_key(&request),
            &request.request,
            20,
            1,
        ),
        PROOF_UNBOUND,
    );

    denied(
        verify_request_proof(
            proof,
            &request.capability,
            subject_key(&request),
            &request.request,
            51,
            1,
        ),
        PROOF_WINDOW,
    );
    denied(
        verify_request_proof(
            proof,
            &request.capability,
            subject_key(&request),
            &request.request,
            10,
            1,
        ),
        PROOF_WINDOW,
    );
}

#[test]
fn duplicate_reordered_and_unknown_option_inputs_fail_closed() {
    let (_, _, request) = fixture();
    let mut duplicate = request.request.clone();
    duplicate.headers.push(duplicate.headers[0].clone());
    invalid(duplicate.validate_bounds(), HEADER_ORDER);

    let mut reordered = request.request.clone();
    reordered.headers.push(
        HeaderField::normalized("accept", b"application/json").test_expect("additional header"),
    );
    invalid(reordered.validate_bounds(), HEADER_ORDER);

    let mut value = serde_json::to_value(&request).test_expect("value");
    value["request"]["options"]["unknownTransportBehavior"] = serde_json::json!(true);
    malformed_shape(decode_execute_request(
        &serde_json::to_vec(&value).test_expect("wire"),
    ));
    invalid(
        decode_execute_request(&vec![b' '; MAX_WIRE_BYTES + 1]),
        "broker execute frame is empty or oversized",
    );
}

#[track_caller]
fn refusal<T>(result: Result<T, BrokerError>, code: &str) -> BrokerError {
    match result {
        Err(error) => {
            assert_eq!(error.diagnostic_code(), code, "{error:?}");
            error
        }
        Ok(_) => panic!("operation was accepted"),
    }
}

#[track_caller]
fn subject_key(request: &BrokerExecuteRequest) -> &chio_core_types::PublicKey {
    request.subject_key().test_expect("subject key")
}

fn denied<T>(result: Result<T, BrokerError>, message: &str) {
    let error = refusal(result, "authorization_denied");
    assert!(
        matches!(&error, BrokerError::AuthorizationDenied(actual) if actual == message),
        "{error:?}"
    );
}

#[track_caller]
fn invalid<T>(result: Result<T, BrokerError>, message: &str) {
    let error = refusal(result, "invalid_request");
    assert!(
        matches!(&error, BrokerError::InvalidRequest(actual) if actual == message),
        "{error:?}"
    );
}

#[track_caller]
fn malformed_shape<T>(result: Result<T, BrokerError>) {
    let error = refusal(result, "signed_json_invalid_shape");
    assert!(
        matches!(
            &error,
            BrokerError::UntrustedInput(chio_core_types::canonical::UntrustedJsonError::Decode(_))
        ),
        "{error:?}"
    );
}

const PROOF_UNBOUND: &str = "request proof does not bind the complete request";
const PROOF_WINDOW: &str =
    "request proof is outside the capability interval, stale, or from the future";
const CAPABILITY_SIGNATURE: &str = "broker capability signature is invalid";
const CAPABILITY_TRUST: &str = "broker capability issuer or audience is invalid";
const CAPABILITY_BOUNDS: &str =
    "broker capability identity, time, adapter, or execution bound is invalid";
const HEADER_ORDER: &str = "caller headers must be strictly sorted without duplicates";

fn key_entry(id: &str, key: &chio_core_types::PublicKey) -> serde_json::Value {
    let mut entry = serde_json::Map::new();
    entry.insert(id.to_string(), serde_json::json!(key));
    serde_json::Value::Object(entry)
}

#[test]
fn execute_keys_hold_exactly_the_capability_subject() {
    let (_, caller, request) = fixture();
    assert_eq!(
        request.subject_key().test_expect("subject key"),
        &caller.public_key()
    );
    let bytes = serde_json::to_vec(&request).test_expect("encode");
    let original: serde_json::Value = serde_json::from_slice(&bytes).test_expect("value");
    let other = Keypair::from_seed(&[11; 32]).public_key();

    let mut foreign = original.clone();
    foreign["keys"] = key_entry(&other.id().to_hex(), &other);
    let decoded = decode_execute_request(&serde_json::to_vec(&foreign).test_expect("encode"))
        .test_expect("decode");
    assert!(decoded.subject_key().is_err());

    let mut relabeled = original.clone();
    relabeled["keys"] = key_entry(&caller.public_key().id().to_hex(), &other);
    malformed_shape(decode_execute_request(
        &serde_json::to_vec(&relabeled).test_expect("encode"),
    ));

    let mut doubled = original.clone();
    doubled["keys"][other.id().to_hex()] = serde_json::json!(other);
    malformed_shape(decode_execute_request(
        &serde_json::to_vec(&doubled).test_expect("encode"),
    ));

    let mut empty = original;
    empty["keys"] = serde_json::json!({});
    malformed_shape(decode_execute_request(
        &serde_json::to_vec(&empty).test_expect("encode"),
    ));
}
