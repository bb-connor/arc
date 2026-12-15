//! Tests for the remote signer. The mock service is a loopback HTTP server
//! that counts every request it receives and signs with a hedged
//! [`Keypair`].

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use base64::Engine as _;
use chio_core_types::canonical::{CanonicalBytes, CanonicalJsonWitness};
use chio_core_types::capability::token::CHIO_CAPABILITY_SCHEMA;
use chio_core_types::crypto::{sign_wrapped_bytes, Keypair};
use chio_test_support::prelude::*;
use serde_json::{json, Value};

use super::*;

const TOKEN: &str = "remote-secret-sentinel-7f3a";
const RECEIPT_SCHEMA: &str = "chio.receipt.v1";
const DISPATCH_SCHEMA: &str = "chio.execution_nonce.v1";
const JWS: &[u8] = b"eyJhbGciOiJNTC1EU0EtODcifQ.eyJzdWIiOiJyZW1vdGUifQ";
const DSSE: &[u8] = b"DSSEv1 28 application/vnd.in-toto+json 2 {}";
const TIMEOUT: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn token() -> Zeroizing<String> {
    Zeroizing::new(TOKEN.to_owned())
}

fn body(label: &str) -> CanonicalBytes<CanonicalJsonWitness> {
    CanonicalBytes::from_serializable(&json!({ "fixture": label })).test_unwrap()
}

fn wrapper(schema: &str, label: &str) -> SigningWrapper {
    SigningWrapper::new(schema, &body(label)).test_unwrap()
}

fn keypair(seed: u8) -> Keypair {
    Keypair::from_seed(&[seed; 32])
}

fn pin(keypair: &Keypair, role: AuthorityRole) -> RemoteSigningKey {
    RemoteSigningKey::new("finding-listing", 7, keypair.public_key(), role).test_unwrap()
}

/// The preflight body an honest service returns for `key`.
fn key_document(key: &RemoteSigningKey) -> Value {
    json!({
        "schema": HTTP_KEY_RESPONSE_SCHEMA,
        "keyHandle": key.key_handle(),
        "keyVersion": key.key_version(),
        "keyId": key.key_id().to_hex(),
        "role": key.role().as_str(),
        "publicKey": key.public_key.to_text(),
    })
}

/// The reply an honest service gives to `request` with `signature`.
fn sign_reply(request: &Value, signature: &Signature) -> Value {
    let binding = &request["binding"];
    json!({
        "schema": HTTP_SIGN_RESPONSE_SCHEMA,
        "requestId": request["requestId"],
        "nonce": binding["nonce"],
        "keyHandle": binding["keyHandle"],
        "keyVersion": binding["keyVersion"],
        "keyId": binding["keyId"],
        "messageSha256": binding["messageSha256"],
        "signature": signature.to_text(),
    })
}

/// The message bytes a sign request carries.
fn sent_message(request: &Value) -> Vec<u8> {
    let encoded = request["binding"]["message"].as_str().test_unwrap();
    URL_SAFE_NO_PAD.decode(encoded).test_unwrap()
}

/// How the mock signs what it receives. It cannot sign raw wrapper bytes,
/// so for a wrapper it signs the schema and body the test names, after
/// checking that the wrapper it received is that one.
#[derive(Clone)]
enum Signs {
    Wrapper(&'static str, &'static str),
    Exempt(ExemptFormat),
}

fn honest_signature(keypair: &Keypair, signs: &Signs, request: &Value) -> Signature {
    let message = sent_message(request);
    match signs {
        Signs::Wrapper(schema, label) => {
            assert_eq!(
                message.as_slice(),
                wrapper(schema, label).as_bytes().as_slice()
            );
            keypair.sign_wrapped(schema, &body(label)).test_unwrap()
        }
        Signs::Exempt(format) => keypair.sign_exempt(*format, &message).test_unwrap(),
    }
}

// ---------------------------------------------------------------------------
// Mock service
// ---------------------------------------------------------------------------

/// One request the mock received.
#[derive(Clone)]
struct Seen {
    head: String,
    json: Option<Value>,
}

impl Seen {
    fn is_sign(&self) -> bool {
        self.head.starts_with("POST ")
    }
}

enum Reply {
    Json(Value),
    Redirect(Value),
    Status(u16),
    /// Close the connection without answering.
    Hangup,
    /// Wait longer than the client's timeout, then close.
    Stall(Duration),
}

type Handler = Box<dyn FnMut(&Seen) -> Reply + Send>;

struct MockService {
    base_url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl MockService {
    fn start(mut handler: Handler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").test_unwrap();
        let address = listener.local_addr().test_unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let seen = Arc::clone(&seen);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(mut stream) = stream else { continue };
                    let Some(request) = read_request(&mut stream) else {
                        continue;
                    };
                    seen.lock().test_unwrap().push(request.clone());
                    match handler(&request) {
                        Reply::Json(body) => write_response(&mut stream, 200, &body.to_string()),
                        Reply::Redirect(body) => {
                            write_response(&mut stream, 307, &body.to_string())
                        }
                        Reply::Status(status) => write_response(&mut stream, status, "{}"),
                        Reply::Hangup => {}
                        Reply::Stall(duration) => thread::sleep(duration),
                    }
                }
            })
        };
        Self {
            base_url: format!("http://{address}"),
            seen,
            stop,
            thread: Some(thread),
        }
    }

    /// A service that answers the preflight with `key` and signs honestly.
    fn honest(keypair: Keypair, key: &RemoteSigningKey, signs: Signs) -> Self {
        Self::with_sign_reply(key, move |request| {
            Reply::Json(sign_reply(
                request,
                &honest_signature(&keypair, &signs, request),
            ))
        })
    }

    /// A service with an honest preflight for `key` and the given sign reply.
    fn with_sign_reply(
        key: &RemoteSigningKey,
        mut sign: impl FnMut(&Value) -> Reply + Send + 'static,
    ) -> Self {
        let document = key_document(key);
        Self::start(Box::new(move |seen| {
            if seen.is_sign() {
                sign(seen.json.as_ref().test_unwrap())
            } else {
                Reply::Json(document.clone())
            }
        }))
    }

    /// A service whose preflight answers `document`.
    fn with_key_document(document: Value) -> Self {
        Self::start(Box::new(move |_| Reply::Json(document.clone())))
    }

    fn connect(&self, key: RemoteSigningKey) -> Result<RoleSigner> {
        HttpRemoteSigner::connect(&self.base_url, key, token(), TIMEOUT)
    }

    fn requests(&self) -> usize {
        self.seen.lock().test_unwrap().len()
    }

    fn sign_requests(&self) -> Vec<Value> {
        self.seen
            .lock()
            .test_unwrap()
            .iter()
            .filter(|seen| seen.is_sign())
            .filter_map(|seen| seen.json.clone())
            .collect()
    }

    fn heads(&self) -> Vec<String> {
        self.seen
            .lock()
            .test_unwrap()
            .iter()
            .map(|seen| seen.head.clone())
            .collect()
    }
}

impl Drop for MockService {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the accept loop so it sees the stop flag.
        let _ = TcpStream::connect(self.base_url.trim_start_matches("http://"));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Seen> {
    stream.set_read_timeout(Some(TIMEOUT)).ok()?;
    let mut request = Vec::new();
    let mut buffer = [0_u8; 8192];
    let mut header_end = None;
    let mut content_length = 0_usize;
    loop {
        let read = stream.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
        if header_end.is_none() {
            header_end = request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map(|position| position + 4);
            if let Some(end) = header_end {
                content_length = String::from_utf8_lossy(&request[..end])
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
            }
        }
        if header_end.is_some_and(|end| request.len() >= end + content_length) {
            break;
        }
    }
    let end = header_end?;
    let head = String::from_utf8_lossy(&request[..end]).into_owned();
    let json = serde_json::from_slice(&request[end..]).ok();
    Some(Seen { head, json })
}

fn write_response(stream: &mut TcpStream, status: u16, body: &str) {
    let location = if status == 307 {
        "Location: /redirected\r\n"
    } else {
        ""
    };
    let response = format!(
        "HTTP/1.1 {status} Mock\r\n{location}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
}

/// A backend built without the preflight, for testing its own message check
/// beneath the role signer. Production code cannot build one.
fn bare_backend(service: &MockService, key: RemoteSigningKey) -> HttpBackend {
    HttpBackend::new(&service.base_url, key, token(), TIMEOUT).test_unwrap()
}

fn assert_signing_failed(result: Result<SigningOutcome>, expected: &str) -> Error {
    let error = result.test_expect_err("signing must be refused");
    assert!(
        matches!(&error, Error::SigningFailed(message) if message == expected),
        "expected SigningFailed({expected}), got {error:?}"
    );
    error
}

fn assert_role_refused(result: Result<SigningOutcome>, role: AuthorityRole) -> Error {
    let error = result.test_expect_err("the role must refuse");
    assert!(
        matches!(&error, Error::RoleRefusedSchema { role: refused } if *refused == role),
        "expected RoleRefusedSchema {{ {role} }}, got {error:?}"
    );
    error
}

// ---------------------------------------------------------------------------
// Property row 4: message kind
// ---------------------------------------------------------------------------

#[test]
fn remote_signer_refuses_a_message_that_is_not_a_v2_wrapper_or_its_configured_exempt_format() {
    // Receipt key: both exempt formats are refused by the role signer and by
    // the backend beneath it.
    let signing_key = keypair(41);
    let key = pin(&signing_key, AuthorityRole::Receipt);
    let service = MockService::honest(
        signing_key.clone(),
        &key,
        Signs::Wrapper(RECEIPT_SCHEMA, "row-4"),
    );
    let signer = service.connect(key.clone()).test_unwrap();
    let backend = bare_backend(&service, key);
    let after_preflight = service.requests();
    for (format, bytes) in [
        (ExemptFormat::JwsSigningInput, JWS),
        (ExemptFormat::DssePae, DSSE),
    ] {
        let message = SigningMessage::exempt(format, bytes).test_unwrap();
        assert_role_refused(signer.sign(message), AuthorityRole::Receipt);
        assert_signing_failed(backend.sign(message), REFUSED_MESSAGE_KIND);
    }

    // An 88-byte v1 wrapper, 151 and 153 bytes, and 152 bytes without the v2
    // prefix: no `SigningMessage` can carry them, so no signer can be asked.
    let mut v1 = b"chio.signing-wrapper.v1\0".to_vec();
    v1.extend_from_slice(&[0x5a; 64]);
    assert_eq!(v1.len(), 88);
    let good = *wrapper(RECEIPT_SCHEMA, "row-4").as_bytes();
    let mut long = good.to_vec();
    long.push(0);
    let mut unprefixed = good;
    unprefixed[0] ^= 1;
    for bytes in [&v1[..], &good[..151], &long[..], &unprefixed[..]] {
        assert!(SigningWrapper::from_bytes(bytes).is_err());
        for format in [ExemptFormat::JwsSigningInput, ExemptFormat::DssePae] {
            assert!(SigningMessage::exempt(format, bytes).is_err());
        }
    }
    assert_eq!(service.requests(), after_preflight);

    // A wrapper in the role is signed: the positive control for this key.
    let outcome = sign_wrapped_bytes(&signer, RECEIPT_SCHEMA, &body("row-4")).test_unwrap();
    verify_wrapper(
        &signing_key.public_key(),
        &wrapper(RECEIPT_SCHEMA, "row-4"),
        &outcome.signature,
    )
    .test_unwrap();
    assert_eq!(service.requests(), after_preflight + 1);

    // ExemptJws key: a wrapper and a DSSE PAE are refused, a JWS signing
    // input is signed. ExemptDsse key: the reverse.
    for (role, accepted_format, accepted, refused_format, refused, kind) in [
        (
            AuthorityRole::ExemptJws,
            ExemptFormat::JwsSigningInput,
            JWS,
            ExemptFormat::DssePae,
            DSSE,
            KIND_JWS_SIGNING_INPUT,
        ),
        (
            AuthorityRole::ExemptDsse,
            ExemptFormat::DssePae,
            DSSE,
            ExemptFormat::JwsSigningInput,
            JWS,
            KIND_DSSE_PAE,
        ),
    ] {
        let signing_key = keypair(42);
        let key = pin(&signing_key, role);
        let service =
            MockService::honest(signing_key.clone(), &key, Signs::Exempt(accepted_format));
        let signer = service.connect(key.clone()).test_unwrap();
        let backend = bare_backend(&service, key);
        let after_preflight = service.requests();

        assert_role_refused(
            sign_wrapped_bytes(&signer, RECEIPT_SCHEMA, &body("row-4")),
            role,
        );
        let wrong_format = SigningMessage::exempt(refused_format, refused).test_unwrap();
        assert_role_refused(signer.sign(wrong_format), role);
        assert_signing_failed(backend.sign(wrong_format), REFUSED_MESSAGE_KIND);
        assert_eq!(service.requests(), after_preflight);

        let message = SigningMessage::exempt(accepted_format, accepted).test_unwrap();
        let outcome = signer.sign(message).test_unwrap();
        verify_exempt(
            &signing_key.public_key(),
            accepted_format,
            accepted,
            &outcome.signature,
        )
        .test_unwrap();
        let requests = service.sign_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["binding"]["kind"], kind);
        assert_eq!(sent_message(&requests[0]), accepted);
    }
}

#[test]
fn backend_refuses_a_wrapper_for_an_exempt_role_beneath_the_role_signer() {
    // The role signer refuses this first; the backend refuses it again.
    let signing_key = keypair(43);
    let key = pin(&signing_key, AuthorityRole::ExemptJws);
    let service = MockService::honest(
        signing_key.clone(),
        &key,
        Signs::Exempt(ExemptFormat::JwsSigningInput),
    );
    let backend = bare_backend(&service, key);
    let error = sign_wrapped_bytes(&backend, RECEIPT_SCHEMA, &body("exempt-role"))
        .test_expect_err("an exempt key must not sign a wrapper");
    assert!(matches!(&error, Error::SigningFailed(message) if message == REFUSED_MESSAGE_KIND));
    assert_eq!(service.requests(), 0);
}

#[test]
fn exempt_message_over_the_size_bound_is_refused_before_any_send() {
    let signing_key = keypair(44);
    let key = pin(&signing_key, AuthorityRole::ExemptJws);
    let service = MockService::honest(
        signing_key.clone(),
        &key,
        Signs::Exempt(ExemptFormat::JwsSigningInput),
    );
    let signer = service.connect(key).test_unwrap();
    let after_preflight = service.requests();

    let jws_of_len = |len: usize| {
        let mut bytes = vec![b'a'; len];
        bytes[len / 2] = b'.';
        bytes
    };
    let oversized = jws_of_len(MAX_EXEMPT_MESSAGE_BYTES + 1);
    let message = SigningMessage::exempt(ExemptFormat::JwsSigningInput, &oversized).test_unwrap();
    assert_signing_failed(signer.sign(message), REFUSED_OVERSIZED_EXEMPT);
    assert_eq!(service.requests(), after_preflight);

    let at_bound = jws_of_len(MAX_EXEMPT_MESSAGE_BYTES);
    let message = SigningMessage::exempt(ExemptFormat::JwsSigningInput, &at_bound).test_unwrap();
    let outcome = signer.sign(message).test_unwrap();
    verify_exempt(
        &signing_key.public_key(),
        ExemptFormat::JwsSigningInput,
        &at_bound,
        &outcome.signature,
    )
    .test_unwrap();
}

// ---------------------------------------------------------------------------
// Property row 9: schema digest outside the role
// ---------------------------------------------------------------------------

#[test]
fn remote_signer_refuses_a_wrapper_whose_schema_digest_is_outside_its_role() {
    let signing_key = keypair(45);
    let key = pin(&signing_key, AuthorityRole::Receipt);
    let service = MockService::honest(signing_key, &key, Signs::Wrapper(RECEIPT_SCHEMA, "row-9"));
    let signer = service.connect(key).test_unwrap();
    let after_preflight = service.requests();

    for schema in [CHIO_CAPABILITY_SCHEMA, DISPATCH_SCHEMA] {
        assert_role_refused(
            sign_wrapped_bytes(&signer, schema, &body("row-9")),
            AuthorityRole::Receipt,
        );
    }
    // An unregistered schema id cannot become a wrapper at all, so it is
    // refused before the role signer is reached.
    let error = sign_wrapped_bytes(&signer, "chio.not-a-registered-schema.v1", &body("row-9"))
        .test_expect_err("an unregistered schema id must be refused");
    assert!(matches!(error, Error::UnregisteredSchemaId(_)));
    assert_eq!(service.requests(), after_preflight);
}

#[test]
fn remote_signer_signs_a_wrapper_in_its_role() {
    let signing_key = keypair(46);
    let key = pin(&signing_key, AuthorityRole::Receipt);
    let service = MockService::honest(
        signing_key.clone(),
        &key,
        Signs::Wrapper(RECEIPT_SCHEMA, "in-role"),
    );
    let signer = service.connect(key.clone()).test_unwrap();
    assert_eq!(signer.role(), AuthorityRole::Receipt);
    assert_eq!(signer.public_key().test_unwrap(), signing_key.public_key());

    let outcome = sign_wrapped_bytes(&signer, RECEIPT_SCHEMA, &body("in-role")).test_unwrap();
    let sent = wrapper(RECEIPT_SCHEMA, "in-role");
    verify_wrapper(&signing_key.public_key(), &sent, &outcome.signature).test_unwrap();
    assert_eq!(outcome.public_key, signing_key.public_key());

    let heads = service.heads();
    assert_eq!(heads.len(), 2);
    assert!(heads[0].starts_with("GET /v1/signing-keys/finding-listing HTTP/1.1"));
    assert!(heads[1].starts_with("POST /v1/signing-keys/finding-listing/sign HTTP/1.1"));
    for head in &heads {
        assert!(head.to_ascii_lowercase().contains(&format!(
            "authorization: bearer {}",
            TOKEN.to_ascii_lowercase()
        )));
    }
    let request = &service.sign_requests()[0];
    let binding = &request["binding"];
    assert_eq!(request["schema"], HTTP_SIGN_REQUEST_SCHEMA);
    assert_eq!(binding["keyHandle"], "finding-listing");
    assert_eq!(binding["keyVersion"], 7);
    assert_eq!(binding["keyId"], key.key_id().to_hex());
    assert_eq!(binding["role"], "receipt");
    assert_eq!(binding["kind"], KIND_WRAPPER);
    assert_eq!(sent_message(request), sent.as_bytes());
    assert_eq!(binding["messageSha256"], sha256(sent.as_bytes()).to_hex());
    let nonce = binding["nonce"].as_str().test_unwrap();
    assert_eq!(nonce.len(), 2 * NONCE_LEN);
    assert!(nonce
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    // The request id is SHA-256 over the canonical `{ schema, binding }`.
    let preimage = json!({ "schema": HTTP_SIGN_REQUEST_SCHEMA, "binding": binding });
    assert_eq!(
        request["requestId"],
        sha256(&canonical_json_bytes(&preimage).test_unwrap()).to_hex()
    );
}

// ---------------------------------------------------------------------------
// Construction and preflight
// ---------------------------------------------------------------------------

fn assert_preflight_refused(tamper: impl FnOnce(&mut Value)) {
    let signing_key = keypair(47);
    let key = pin(&signing_key, AuthorityRole::Receipt);
    let mut document = key_document(&key);
    tamper(&mut document);
    let service = MockService::with_key_document(document);
    let error = service
        .connect(key)
        .test_expect_err("the preflight must refuse");
    assert!(
        matches!(&error, Error::SigningFailed(message) if message == INVALID_KEY_BINDING),
        "got {error:?}"
    );
    assert_eq!(service.requests(), 1);
    assert!(service.sign_requests().is_empty());
}

#[test]
fn connect_refuses_a_preflight_with_another_key_id() {
    assert_preflight_refused(|document| {
        document["keyId"] = json!(keypair(90).public_key().id().to_hex());
    });
}

#[test]
fn connect_refuses_a_preflight_with_another_public_key() {
    // A self-consistent document for another key.
    assert_preflight_refused(|document| {
        let other = keypair(91).public_key();
        document["publicKey"] = json!(other.to_text());
        document["keyId"] = json!(other.id().to_hex());
    });
}

#[test]
fn connect_refuses_a_short_public_key_even_with_the_pinned_key_id() {
    assert_preflight_refused(|document| {
        document["publicKey"] = json!(format!("pk1.{}", URL_SAFE_NO_PAD.encode([0x42_u8; 32])));
    });
}

#[test]
fn connect_refuses_a_preflight_with_another_role() {
    assert_preflight_refused(|document| document["role"] = json!("dispatch"));
}

#[test]
fn connect_refuses_a_preflight_with_another_version() {
    assert_preflight_refused(|document| document["keyVersion"] = json!(8));
}

#[test]
fn connect_refuses_a_preflight_with_another_handle() {
    assert_preflight_refused(|document| document["keyHandle"] = json!("finding-venue"));
}

#[test]
fn connect_refuses_a_preflight_with_another_schema_tag() {
    assert_preflight_refused(|document| document["schema"] = json!(HTTP_SIGN_RESPONSE_SCHEMA));
}

#[test]
fn connect_refuses_a_preflight_whose_key_id_does_not_hash_from_its_public_key() {
    // The key id is the pinned one; the public key beside it is not.
    assert_preflight_refused(|document| {
        document["publicKey"] = json!(keypair(92).public_key().to_text());
    });
}

#[test]
fn connect_refuses_a_preflight_in_the_old_shape() {
    let signing_key = keypair(48);
    let key = pin(&signing_key, AuthorityRole::Receipt);
    let mut document = key_document(&key);
    document["algorithm"] = json!("ed25519");
    let service = MockService::with_key_document(document);
    assert!(matches!(
        service.connect(key),
        Err(Error::UntrustedInput(_))
    ));
}

#[test]
fn remote_signing_key_refuses_bad_handle_and_zero_version() {
    let public_key = keypair(49).public_key();
    let too_long = "a".repeat(MAX_KEY_HANDLE_BYTES + 1);
    for handle in [
        "",
        ".",
        "..",
        "a/b",
        "a b",
        "a?b",
        "a%2fb",
        too_long.as_str(),
    ] {
        assert!(
            RemoteSigningKey::new(handle, 1, public_key.clone(), AuthorityRole::Receipt).is_err(),
            "handle {handle:?} must be refused"
        );
    }
    assert!(RemoteSigningKey::new(
        "finding-listing",
        0,
        public_key.clone(),
        AuthorityRole::Receipt
    )
    .is_err());
    let longest = "a".repeat(MAX_KEY_HANDLE_BYTES);
    for handle in ["finding-listing", "a.b:c_d-e", longest.as_str()] {
        assert!(
            RemoteSigningKey::new(handle, 1, public_key.clone(), AuthorityRole::Receipt).is_ok()
        );
    }
}

#[test]
fn production_remote_signer_requires_https() {
    let key = pin(&keypair(50), AuthorityRole::Receipt);
    for url in [
        "http://example.com",
        "ftp://127.0.0.1",
        "https://user:pass@example.com",
        "https://example.com/?query=1",
        "https://example.com/#fragment",
        "not a url",
    ] {
        assert!(
            HttpRemoteSigner::connect(url, key.clone(), token(), TIMEOUT).is_err(),
            "{url} must be refused"
        );
    }
}

#[test]
fn connect_refuses_an_invalid_credential_or_timeout_before_any_request() {
    let signing_key = keypair(51);
    let key = pin(&signing_key, AuthorityRole::Receipt);
    let service = MockService::with_key_document(key_document(&key));
    for credential in [
        String::new(),
        "token\nInjected: header".to_owned(),
        "a".repeat(MAX_BEARER_TOKEN_BYTES + 1),
    ] {
        assert!(HttpRemoteSigner::connect(
            &service.base_url,
            key.clone(),
            Zeroizing::new(credential),
            TIMEOUT
        )
        .is_err());
    }
    for timeout in [Duration::ZERO, MAX_TIMEOUT + Duration::from_millis(1)] {
        assert!(
            HttpRemoteSigner::connect(&service.base_url, key.clone(), token(), timeout).is_err()
        );
    }
    assert_eq!(service.requests(), 0);
}

// ---------------------------------------------------------------------------
// Response binding, replay, downgrade, confused deputy
// ---------------------------------------------------------------------------

/// Connect a Receipt key to a service whose sign reply is `reply`, sign one
/// wrapper, and return the result and the service.
fn sign_against(
    signing_key: &Keypair,
    reply: impl FnMut(&Value) -> Reply + Send + 'static,
) -> (Result<SigningOutcome>, MockService) {
    let key = pin(signing_key, AuthorityRole::Receipt);
    let service = MockService::with_sign_reply(&key, reply);
    let signer = service.connect(key).test_unwrap();
    let result = sign_wrapped_bytes(&signer, RECEIPT_SCHEMA, &body("binding"));
    (result, service)
}

fn honest_reply(signing_key: &Keypair, request: &Value) -> Value {
    sign_reply(
        request,
        &honest_signature(
            signing_key,
            &Signs::Wrapper(RECEIPT_SCHEMA, "binding"),
            request,
        ),
    )
}

#[test]
fn response_with_another_request_id_is_refused() {
    let signing_key = keypair(52);
    let service_key = signing_key.clone();
    let (result, service) = sign_against(&signing_key, move |request| {
        let mut reply = honest_reply(&service_key, request);
        reply["requestId"] = json!(sha256(b"another request").to_hex());
        Reply::Json(reply)
    });
    assert_signing_failed(result, INVALID_RESPONSE_BINDING);
    assert_eq!(service.sign_requests().len(), 1);
}

#[test]
fn response_without_nonce_is_refused_even_with_matching_request_id() {
    let signing_key = keypair(52);
    let service_key = signing_key.clone();
    let (result, service) = sign_against(&signing_key, move |request| {
        // Keep the signature and the request ID that already commits to this nonce.
        let mut reply = honest_reply(&service_key, request);
        let nonce = reply.as_object_mut().test_unwrap().remove("nonce");
        assert_eq!(nonce.as_ref(), Some(&request["binding"]["nonce"]));
        Reply::Json(reply)
    });
    assert!(matches!(result, Err(Error::UntrustedInput(_))));
    assert_eq!(service.requests(), 2);
    assert_eq!(service.sign_requests().len(), 1);
}

#[test]
fn reply_for_another_request_is_refused() {
    // The service answers the second request with its whole, validly signed
    // reply to the first. The nonce and request id are the first request's.
    let signing_key = keypair(53);
    let key = pin(&signing_key, AuthorityRole::Receipt);
    let service_key = signing_key.clone();
    let mut first_reply: Option<Value> = None;
    let service = MockService::with_sign_reply(&key, move |request| {
        let reply = first_reply
            .get_or_insert_with(|| honest_reply(&service_key, request))
            .clone();
        Reply::Json(reply)
    });
    let signer = service.connect(key).test_unwrap();
    sign_wrapped_bytes(&signer, RECEIPT_SCHEMA, &body("binding")).test_unwrap();
    assert_signing_failed(
        sign_wrapped_bytes(&signer, RECEIPT_SCHEMA, &body("binding")),
        INVALID_RESPONSE_BINDING,
    );
    assert_eq!(service.sign_requests().len(), 2);
}

#[test]
fn two_requests_for_one_wrapper_carry_different_nonces_and_request_ids() {
    let signing_key = keypair(54);
    let key = pin(&signing_key, AuthorityRole::Receipt);
    let service = MockService::honest(signing_key, &key, Signs::Wrapper(RECEIPT_SCHEMA, "twice"));
    let signer = service.connect(key).test_unwrap();
    for _ in 0..2 {
        sign_wrapped_bytes(&signer, RECEIPT_SCHEMA, &body("twice")).test_unwrap();
    }
    let requests = service.sign_requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0]["binding"]["message"],
        requests[1]["binding"]["message"]
    );
    assert_ne!(
        requests[0]["binding"]["nonce"],
        requests[1]["binding"]["nonce"]
    );
    assert_ne!(requests[0]["requestId"], requests[1]["requestId"]);
}

#[test]
fn response_with_an_algorithm_member_is_refused() {
    let signing_key = keypair(55);
    let service_key = signing_key.clone();
    let (result, _service) = sign_against(&signing_key, move |request| {
        let mut reply = honest_reply(&service_key, request);
        reply["algorithm"] = json!("ed25519");
        Reply::Json(reply)
    });
    assert!(matches!(result, Err(Error::UntrustedInput(_))));
}

#[test]
fn response_signature_from_another_key_is_refused() {
    let signing_key = keypair(56);
    let other_key = keypair(57);
    let (result, _service) = sign_against(&signing_key, move |request| {
        Reply::Json(honest_reply(&other_key, request))
    });
    assert_signing_failed(result, FAILED_LOCAL_VERIFICATION);
}

#[test]
fn response_signature_over_another_wrapper_is_refused() {
    // A valid signature by the pinned key over another wrapper of the same
    // schema. The client verifies over the bytes it sent.
    let signing_key = keypair(58);
    let service_key = signing_key.clone();
    let (result, _service) = sign_against(&signing_key, move |request| {
        let other = service_key
            .sign_wrapped(RECEIPT_SCHEMA, &body("another body"))
            .test_unwrap();
        Reply::Json(sign_reply(request, &other))
    });
    assert_signing_failed(result, FAILED_LOCAL_VERIFICATION);
}

#[test]
fn response_signature_over_another_exempt_message_is_refused() {
    // Keep every echoed field intact. Only verification against the original
    // bytes distinguishes this reply from an honest one.
    for (role, format, original, other) in [
        (
            AuthorityRole::ExemptJws,
            ExemptFormat::JwsSigningInput,
            JWS,
            b"eyJhbGciOiJNTC1EU0EtODcifQ.eyJzdWIiOiJsb2NhbCJ9".as_slice(),
        ),
        (
            AuthorityRole::ExemptDsse,
            ExemptFormat::DssePae,
            DSSE,
            b"DSSEv1 28 application/vnd.in-toto+json 2 []".as_slice(),
        ),
    ] {
        let signing_key = keypair(70);
        let key = pin(&signing_key, role);
        let signature = signing_key.sign_exempt(format, other).test_unwrap();
        verify_exempt(&signing_key.public_key(), format, other, &signature).test_unwrap();
        let service = MockService::with_sign_reply(&key, move |request| {
            Reply::Json(sign_reply(request, &signature))
        });
        let signer = service.connect(key).test_unwrap();
        let message = SigningMessage::exempt(format, original).test_unwrap();
        assert_signing_failed(signer.sign(message), FAILED_LOCAL_VERIFICATION);
        let requests = service.sign_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(sent_message(&requests[0]), original);
        assert_eq!(requests[0]["binding"]["role"], role.as_str());
        assert_eq!(
            requests[0]["binding"]["messageSha256"],
            sha256(original).to_hex()
        );
    }
}

#[test]
fn response_with_another_key_id_or_message_digest_is_refused() {
    let other_digest = sha256(b"another message").to_hex();
    let other_key_id = keypair(59).public_key().id().to_hex();
    let tampers: [(&str, Value); 7] = [
        ("keyId", json!(other_key_id)),
        ("messageSha256", json!(other_digest)),
        ("keyHandle", json!("finding-venue")),
        ("keyVersion", json!(8)),
        ("nonce", json!("00".repeat(NONCE_LEN))),
        ("schema", json!(HTTP_KEY_RESPONSE_SCHEMA)),
        ("requestId", json!("")),
    ];
    for (member, value) in tampers {
        let signing_key = keypair(60);
        let service_key = signing_key.clone();
        let (result, _service) = sign_against(&signing_key, move |request| {
            let mut reply = honest_reply(&service_key, request);
            reply[member] = value.clone();
            Reply::Json(reply)
        });
        assert_signing_failed(result, INVALID_RESPONSE_BINDING);
    }
}

#[test]
fn ed25519_length_signature_text_is_refused() {
    let ed25519_length = [0x42_u8; 64];
    for text in [
        format!("sig1.{}", URL_SAFE_NO_PAD.encode(ed25519_length)),
        hex::encode(ed25519_length),
    ] {
        let signing_key = keypair(61);
        let service_key = signing_key.clone();
        let (result, _service) = sign_against(&signing_key, move |request| {
            let mut reply = honest_reply(&service_key, request);
            reply["signature"] = json!(text.clone());
            Reply::Json(reply)
        });
        assert_signing_failed(result, MALFORMED_SIGNATURE);
    }
}

#[test]
fn remote_response_accepts_exactly_64_kib_and_refuses_one_more_valid_json_byte() {
    let limit = 64 * 1024;
    assert_eq!(MAX_RESPONSE_BYTES, 64 * 1024);
    let read = |body: &str| read_json::<Value>(Ok(mock_response(200, body)));

    // Both bodies decode to the same object. A reader that silently truncates
    // at the limit would accept the second body as well.
    // Formatting widths cannot represent 65,536. Pad the actual wire bytes.
    let mut body = String::from(r#"{"ok":true}"#);
    body.extend(std::iter::repeat_n(' ', limit - body.len()));
    assert_eq!(body.len(), limit);
    assert_eq!(read(&body).test_unwrap(), json!({"ok": true}));

    body.push(' ');
    assert_eq!(body.len(), limit + 1);
    assert_eq!(
        serde_json::from_str::<Value>(&body).test_unwrap(),
        json!({"ok": true})
    );
    let error = read(&body).test_expect_err("oversized response must reject");
    assert!(
        matches!(error, Error::SigningFailed(message) if message == "remote signer response is too large")
    );
}

#[test]
fn remote_response_rejects_duplicate_and_lossy_original_fields() {
    for body in [
        r#"{"signature":"secret-sentinel","signature":"other"}"#,
        r#"{"extension":9007199254740993}"#,
    ] {
        let response = mock_response(200, body);
        let error =
            read_json::<serde_json::Value>(Ok(response)).test_expect_err("response must reject");
        assert!(matches!(error, Error::UntrustedInput(_)));
        assert!(!format!("{error} {error:?}").contains("secret-sentinel"));
        assert!(std::error::Error::source(&error).is_some());
    }
}

// ---------------------------------------------------------------------------
// Transport faults: fail closed, no retry, never `InvalidSignature`
// ---------------------------------------------------------------------------

fn assert_not_a_signature_verdict(error: &Error) {
    assert!(
        !matches!(
            error,
            Error::InvalidSignature(_)
                | Error::SignatureRejected
                | Error::SignatureVerificationFailed
        ),
        "a network or service fault surfaced as a signature verdict: {error:?}"
    );
}

#[test]
fn preflight_refuses_a_positional_array_of_pinned_fields() {
    let key = pin(&keypair(69), AuthorityRole::Receipt);
    let doc = key_document(&key);
    let service = MockService::with_key_document(json!([
        doc["schema"],
        doc["keyHandle"],
        doc["keyVersion"],
        doc["keyId"],
        doc["role"],
        doc["publicKey"]
    ]));
    let error = service.connect(key).test_expect_err("positional preflight");
    assert!(matches!(error, Error::UntrustedInput(_)));
    assert_eq!(service.requests(), 1);
    assert!(service.sign_requests().is_empty());
}

#[test]
fn signing_refuses_a_positional_array_with_a_valid_bound_signature() {
    let key = keypair(70);
    let service_key = key.clone();
    let (result, service) = sign_against(&key, move |request| {
        let reply = honest_reply(&service_key, request);
        Reply::Json(json!([
            reply["schema"],
            reply["requestId"],
            reply["nonce"],
            reply["keyHandle"],
            reply["keyVersion"],
            reply["keyId"],
            reply["messageSha256"],
            reply["signature"]
        ]))
    });
    assert!(matches!(result, Err(Error::UntrustedInput(_))));
    assert_eq!(service.requests(), 2);
    assert_eq!(service.sign_requests().len(), 1);
}

#[test]
fn preflight_rejects_a_redirect_even_with_the_pinned_document() {
    let key = pin(&keypair(67), AuthorityRole::Receipt);
    let document = key_document(&key);
    let service = MockService::start(Box::new(move |_| Reply::Redirect(document.clone())));
    let error = service.connect(key).test_expect_err("redirected preflight");
    assert!(matches!(error, Error::ServiceRefused { status: 307 }));
    assert_eq!(service.requests(), 1);
    assert!(service.sign_requests().is_empty());
}

#[test]
fn signing_rejects_a_redirect_even_with_a_valid_bound_signature() {
    let key = keypair(68);
    let service_key = key.clone();
    let (result, service) = sign_against(&key, move |request| {
        Reply::Redirect(honest_reply(&service_key, request))
    });
    assert!(matches!(result, Err(Error::ServiceRefused { status: 307 })));
    assert_eq!(service.requests(), 2);
    assert_eq!(service.sign_requests().len(), 1);
}

#[test]
fn only_success_statuses_reach_the_json_decoder() {
    for status in [199, 300, 304, 399, 400, 503] {
        // The body would fail JSON decoding if the status check came too late.
        let response = mock_response(status, "invalid");
        assert!(matches!(
            read_json::<Value>(Ok(response)),
            Err(Error::ServiceRefused { status: actual }) if actual == status
        ));
    }
    for status in [200, 201, 299] {
        let response = mock_response(status, "{}");
        assert_eq!(read_json::<Value>(Ok(response)).test_unwrap(), json!({}));
    }
}

#[test]
fn network_fault_is_not_reported_as_invalid_signature() {
    // Nothing listens: connect fails on the preflight.
    let closed = TcpListener::bind("127.0.0.1:0").test_unwrap();
    let address = closed.local_addr().test_unwrap();
    drop(closed);
    let error = HttpRemoteSigner::connect(
        &format!("http://{address}"),
        pin(&keypair(62), AuthorityRole::Receipt),
        token(),
        TIMEOUT,
    )
    .test_expect_err("connect must fail without a service");
    assert!(matches!(error, Error::Transport(_)), "got {error:?}");
    assert_not_a_signature_verdict(&error);

    // The preflight is refused by the service.
    let key = pin(&keypair(63), AuthorityRole::Receipt);
    let service = MockService::start(Box::new(|_| Reply::Status(401)));
    let error = service.connect(key).test_expect_err("401 must refuse");
    assert!(
        matches!(error, Error::ServiceRefused { status: 401 }),
        "got {error:?}"
    );
    assert_not_a_signature_verdict(&error);

    // The sign request is refused by the service.
    let (result, service) = sign_against(&keypair(64), |_| Reply::Status(503));
    let error = result.test_expect_err("503 must refuse");
    assert!(
        matches!(error, Error::ServiceRefused { status: 503 }),
        "got {error:?}"
    );
    assert_not_a_signature_verdict(&error);
    assert_eq!(service.sign_requests().len(), 1);

    // The connection drops after the sign request: one request, no retry,
    // no fallback.
    let (result, service) = sign_against(&keypair(64), |_| Reply::Hangup);
    let error = result.test_expect_err("a dropped connection must refuse");
    assert!(matches!(error, Error::Transport(_)), "got {error:?}");
    assert_not_a_signature_verdict(&error);
    assert_eq!(
        service.sign_requests().len(),
        1,
        "a sign request was retried"
    );
}

#[test]
fn sign_timeout_fails_closed_without_retry() {
    let signing_key = keypair(65);
    let key = pin(&signing_key, AuthorityRole::Receipt);
    let service = MockService::with_sign_reply(&key, |_| Reply::Stall(Duration::from_millis(900)));
    let signer =
        HttpRemoteSigner::connect(&service.base_url, key, token(), Duration::from_millis(300))
            .test_unwrap();
    let error = sign_wrapped_bytes(&signer, RECEIPT_SCHEMA, &body("stall"))
        .test_expect_err("a stalled service must refuse");
    assert!(matches!(error, Error::Transport(_)), "got {error:?}");
    assert_eq!(
        service.sign_requests().len(),
        1,
        "a sign request was retried"
    );
}

// ---------------------------------------------------------------------------
// Hedged signing and secrets
// ---------------------------------------------------------------------------

#[test]
fn two_remote_signatures_over_one_wrapper_both_verify() {
    let signing_key = keypair(66);
    let key = pin(&signing_key, AuthorityRole::Receipt);
    let service = MockService::honest(
        signing_key.clone(),
        &key,
        Signs::Wrapper(RECEIPT_SCHEMA, "hedged"),
    );
    let signer = service.connect(key).test_unwrap();
    let sent = wrapper(RECEIPT_SCHEMA, "hedged");
    for _ in 0..2 {
        let outcome = sign_wrapped_bytes(&signer, RECEIPT_SCHEMA, &body("hedged")).test_unwrap();
        verify_wrapper(&signing_key.public_key(), &sent, &outcome.signature).test_unwrap();
    }
}

#[test]
fn bearer_token_never_appears_in_debug_or_error_text() {
    let signing_key = keypair(67);
    let key = pin(&signing_key, AuthorityRole::Receipt);
    let mut texts = vec![
        format!("{key:?}"),
        format!("{:?}", RemoteSecret::new(token()).test_unwrap()),
    ];

    let service = MockService::honest(
        signing_key.clone(),
        &key,
        Signs::Wrapper(RECEIPT_SCHEMA, "secret"),
    );
    let signer = service.connect(key.clone()).test_unwrap();
    texts.push(format!("{signer:?}"));
    let refused = sign_wrapped_bytes(&signer, CHIO_CAPABILITY_SCHEMA, &body("secret"))
        .test_expect_err("outside the role");
    texts.push(format!("{refused} {refused:?}"));

    let errors = [
        sign_against(&signing_key, |_| Reply::Status(403)).0,
        sign_against(&signing_key, |_| Reply::Hangup).0,
        sign_against(&keypair(68), |request| {
            Reply::Json(honest_reply(&keypair(69), request))
        })
        .0,
        sign_against(&signing_key, |request| {
            let mut reply = honest_reply(&keypair(67), request);
            reply["nonce"] = json!(TOKEN);
            Reply::Json(reply)
        })
        .0,
        sign_against(&signing_key, |request| {
            let mut reply = honest_reply(&keypair(67), request);
            reply["signature"] = json!(TOKEN);
            Reply::Json(reply)
        })
        .0,
    ];
    for result in errors {
        let error = result.test_expect_err("each case must refuse");
        texts.push(format!("{error} {error:?}"));
    }
    let mut document = key_document(&key);
    document["keyHandle"] = json!(TOKEN);
    let error = MockService::with_key_document(document)
        .connect(key)
        .test_expect_err("preflight must refuse");
    texts.push(format!("{error} {error:?}"));

    for text in texts {
        assert!(!text.contains(TOKEN), "token leaked into {text:?}");
    }
}

#[test]
fn remote_secret_is_zeroizing() {
    // Type-level: these bindings do not compile if the token or the header
    // value is held in anything but a zeroizing buffer.
    let secret = RemoteSecret::new(token()).test_unwrap();
    let held: &Arc<Zeroizing<String>> = &secret.0;
    assert_eq!(held.as_str(), TOKEN);
    let header: Zeroizing<String> = secret.authorization();
    assert_eq!(header.as_str(), format!("Bearer {TOKEN}"));
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
}

/// A response as the agent hands it to `read_json`.
fn mock_response(status: u16, body: &str) -> ureq::http::Response<ureq::Body> {
    ureq::http::Response::builder()
        .status(status)
        .body(ureq::Body::builder().data(body.to_owned()))
        .test_unwrap()
}
